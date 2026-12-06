# Check a private TLS endpoint with Docker

The Attestra Private TLS Probe measures one approved endpoint from a Docker runner that can reach it. Use a private IPv4 address and the DNS name on the endpoint's certificate. The Docker lab below gives you a first result with a disposable server.

## Prepare the approval file

Use a UTF-8 JSON file of at most 4 KiB. Include the four required fields below. Add the optional `port` when the endpoint uses a port other than 443.

| Field | Accepted value |
| --- | --- |
| `ipv4` | One private IPv4 address in `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`. The runner must be able to reach that exact address. Loopback addresses such as `127.0.0.1` are rejected. |
| `hostname` | A lowercase DNS name such as `demo.test`, with at least two dot-separated labels. Each label uses letters, digits, or interior hyphens and is at most 63 characters. The full name is at most 253 characters. The final label starts with a letter and must differ from `localhost`. Omit a trailing dot, URL scheme, path, and port. The probe uses this name for SNI and certificate name matching. |
| `endpointId` | A lowercase UUID v4. Generate one for the endpoint and keep the mapping to its hostname and address in your own inventory. |
| `expiresAt` | A future UTC timestamp in the format `YYYY-MM-DDTHH:MM:SS.mmmZ`. Set it for your approved check window. |
| `port` | An integer from 1 to 65535. The default is 443. |

Supply a readable bundle of public CA certificates to `--ca` if the endpoint uses a private CA. Without `--ca`, the probe uses its image's standard trust store.

### Diagnose a rejected approval

Version 0.3.2 groups errors in `ipv4`, `hostname`, `endpointId`, and the required fields under one approval message. Use this optional local check to identify each rejected field. It performs no network operations.

```sh
python3 - approval.json <<'PY'
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_address, ip_network
import json, pathlib, re, sys, uuid

path = pathlib.Path(sys.argv[1])
if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 4096:
    sys.exit("approval.json must be a readable regular file of 1 to 4096 bytes.")
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except (OSError, ValueError) as error:
    sys.exit(f"approval.json must contain valid UTF-8 JSON: {error}")
if not isinstance(data, dict):
    sys.exit("approval.json must contain one JSON object.")
required = {"ipv4", "hostname", "endpointId", "expiresAt"}
errors = [f"{name}: required field is missing." for name in sorted(required - data.keys())]
errors += [f"{name}: unexpected field." for name in sorted(data.keys() - required - {"port"})]
address = data.get("ipv4")
try:
    addr = ip_address(address) if isinstance(address, str) else None
    if not isinstance(addr, IPv4Address) or not any(addr in ip_network(cidr) for cidr in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError
except ValueError:
    if "ipv4" in data:
        errors.append("ipv4: use one reachable RFC 1918 address, such as 10.231.53.4.")
name = data.get("hostname")
labels = name.split(".") if isinstance(name, str) else []
if "hostname" in data and not (len(labels) >= 2 and len(name) <= 253
        and labels[-1] != "localhost" and re.match(r"[a-z]", labels[-1])
        and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels)):
    errors.append("hostname: use a lowercase DNS name with at least two labels, such as demo.test.")
opaque = data.get("endpointId")
try:
    parsed = uuid.UUID(opaque)
    if parsed.version != 4 or str(parsed) != opaque:
        raise ValueError
except (ValueError, TypeError, AttributeError):
    if "endpointId" in data:
        errors.append("endpointId: generate and use a lowercase UUID v4.")
expiry = data.get("expiresAt")
try:
    if not isinstance(expiry, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", expiry):
        raise ValueError
    parsed = datetime.fromisoformat(expiry[:-1] + "+00:00")
    if parsed <= datetime.now(timezone.utc):
        raise ValueError
except ValueError:
    if "expiresAt" in data:
        errors.append("expiresAt: use a valid future UTC time with milliseconds and a trailing Z.")
if "port" in data and not (type(data["port"]) in (int, float)
        and 1 <= data["port"] <= 65535 and data["port"] % 1 == 0):
    errors.append("port: use an integer from 1 to 65535, or omit it for 443.")
if errors:
    sys.exit("\n".join(errors))
print("Approval fields are valid. This check did not test network reachability or certificate trust.")
PY
```

For an actual endpoint, run the probe as a non-root user on a Docker network authorized to reach the exact address and port in the approval. Put the approval file in a local `tls-input` directory. If you supply a private CA bundle, save it as `tls-input/ca.pem` and add `--ca /input/ca.pem` to the image arguments. Keep the approval and CA bundle local. Use the verified `TLS_PROBE` reference from the download guide and set `PROBE_NETWORK` to the name of the authorized Docker network before running the following. [Verify and pull the signed images](README.md#verify-and-pull)

```sh
out=$(mktemp -d "$PWD/attestra-tls-output.XXXXXX")
docker run --rm --pull never --network "$PROBE_NETWORK" --read-only \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,source=$PWD/tls-input,target=/input,readonly" \
  --mount "type=bind,source=$out,target=/out" \
  "$TLS_PROBE" --approval /input/approval.json --output /out/observation.json
```

Review the observation's `status`, `reason`, `nameMatches`, and `chainTrusted` before interpreting the results.

## Run the disposable Docker lab

Verify and pull both v0.3.2 images first. The images support Linux AMD64 and ARM64. Use Docker in Linux-container mode with a POSIX shell and Python 3 on the host. Run the lab in a writable directory on a local test runner with permission to create an internal bridge network. It generates a short-lived fixture key and certificate, starts a direct TLS listener on port 8443 on an internal Docker network, and uses the offline collector to validate the result. Docker publishes no port to the host. Use the generated certificate and key for this disposable lab only. The lab removes its server, network, and key and retains the two JSON files in the output directory.

If Docker reports a subnet overlap, change both `subnet` and `endpoint` to an unused private subnet and an address within it. [Verify and pull the signed images](README.md#verify-and-pull)

```sh
(
  set -eu
  collector='ghcr.io/cisooperator/attestra-cbom-collector@sha256:137411cc3cd6dec307f18b1e4610a9d8f1e5d5bd94fd348028ea39ed26e935b4'
  probe='ghcr.io/cisooperator/attestra-net-probe@sha256:15bc701df735aab6ca3a72f65f0ff479001faa7e7447a1b0619591ee8eb07e7e'
  docker image inspect "$collector" "$probe" >/dev/null
  work=$(mktemp -d "${TMPDIR:-/tmp}/attestra-tls.XXXXXX")
  out=$(mktemp -d "$PWD/attestra-tls-output.XXXXXX")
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
  mkdir "$work/cert" "$work/input"

  docker run --rm --pull never --network none --user "$runner_user" \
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
    s_server -accept "$port" -tls1_3 -groups X25519 \
    -ciphersuites TLS_AES_256_GCM_SHA384 \
    -cert /cert/demo.pem -key /cert/demo.key -quiet -ign_eof >/dev/null
  created_server=yes

  attempts=0
  until docker exec "$server" /bin/sh -c \
    'grep -qs ":20FB.* 0A " /proc/net/tcp /proc/net/tcp6'; do
    attempts=$((attempts + 1))
    if [ "$attempts" -ge 20 ]; then
      docker logs "$server" >&2
      exit 1
    fi
    sleep 1
  done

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

  docker run --rm --pull never --network "$network" --read-only \
    --user "$runner_user" --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=bind,source=$work/input,target=/input,readonly" \
    --mount "type=bind,source=$out,target=/out" \
    "$probe" --approval /input/approval.json --ca /input/ca.pem \
    --output /out/observation.json

  docker run --rm --pull never --network none --read-only \
    --user "$runner_user" --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=bind,source=$out,target=/out" \
    "$collector" --observations /out/observation.json --output /out/tls-review.json

  python3 - "$out/tls-review.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
data = json.loads(path.read_text())
if data.get("format") != "attestra-tls-observations" or data.get("version") != 1:
    sys.exit(f"Unexpected output format in {path}")
rows = data.get("observations") or []
if len(rows) != 1 or rows[0].get("status") != "observed":
    sys.exit(f"TLS observation did not succeed. Review status and reason in {path}")
row = rows[0]
if (row["tls"]["version"] != "TLSv1.3" or row["tls"]["keyExchangeGroup"].upper() != "X25519"
        or not row["certificate"]["nameMatches"] or not row["certificate"]["chainTrusted"]):
    sys.exit(f"Unexpected TLS or trust fields in {path}")
print(f"Observed one TLS 1.3 endpoint with X25519 and a trusted, name-matching certificate. Review {path}")
PY
)
```

The success message points to `tls-review.json`. Expect one observation with the opaque endpoint ID, UTC observation time, `status: observed`, TLS 1.3, group X25519, and true `nameMatches` and `chainTrusted`. The JSON omits the fixture hostname, IP address, and certificate contents. Use **Import TLS observations** in Cryptographic Posture for a reviewed observation from an actual approved endpoint.
