# Check a private TLS endpoint with Docker

The Attestra Private TLS Probe measures one approved endpoint from a Docker runner that can reach it. Use a private IPv4 address and the DNS name on the endpoint's certificate. The Docker lab below gives you a first result with a disposable server.

## Prepare the approval file

Use a UTF-8 JSON file of at most 4 KiB. Include each of the four required fields below once. Add the optional `port` when the endpoint uses a port other than 443.

| Field | Accepted value |
| --- | --- |
| `ipv4` | One private IPv4 address in `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`. The runner must be able to reach that exact address. Loopback addresses such as `127.0.0.1` are rejected. |
| `hostname` | A lowercase DNS name such as `demo.test`, with at least two dot-separated labels. Each label uses letters, digits, or interior hyphens and is at most 63 characters. The full name is at most 253 characters. The final label starts with a letter and must differ from `localhost`. Omit a trailing dot, URL scheme, path, and port. The probe uses this name for SNI and certificate name matching. |
| `endpointId` | A lowercase UUID v4. Generate one for the endpoint and keep the mapping to its hostname and address in your own inventory. |
| `expiresAt` | A future UTC timestamp in the format `YYYY-MM-DDTHH:MM:SS.mmmZ`. Set it for your approved check window. |
| `port` | An integer from 1 to 65535. The default is 443. |

Supply a readable bundle of public CA certificates to `--ca` if the endpoint uses a private CA. Without `--ca`, the probe uses its image's standard trust store.

### Diagnose a rejected approval

Version 0.3.2 groups errors in `ipv4`, `hostname`, `endpointId`, and the required fields under one approval message. This optional local check identifies errors in known fields and rejects duplicate keys before checking field values. Unknown keys and field values stay out of its messages. It performs no network operations.

```sh
python3 - approval.json <<'PY'
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_address, ip_network
import json, pathlib, re, sys, uuid

required = {"ipv4", "hostname", "endpointId", "expiresAt"}
allowed = required | {"port"}

class DuplicateField(ValueError):
    pass

def unique_fields(pairs):
    fields = {}
    for name, value in pairs:
        if name in fields:
            if name in allowed:
                raise DuplicateField(f"{name}: include this field only once.")
            raise DuplicateField("Approval JSON contains a repeated field.")
        fields[name] = value
    return fields

path = pathlib.Path(sys.argv[1])
try:
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 4096:
        sys.exit("approval.json must be a readable regular file of 1 to 4096 bytes.")
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
except DuplicateField as error:
    sys.exit(str(error))
except (OSError, ValueError, RecursionError):
    sys.exit("approval.json must be readable and contain valid UTF-8 JSON.")
if not isinstance(data, dict):
    sys.exit("approval.json must contain one JSON object.")
errors = [f"{name}: required field is missing." for name in sorted(required - data.keys())]
if data.keys() - allowed:
    errors.append("Approval JSON contains an unexpected field.")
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

## Run the disposable private TLS smoke test

[Verify both v0.3.2 signatures and pull both images](README.md#verify-and-pull). Use a local test runner with Docker in Linux-container mode, a POSIX shell, Python 3, and permission to create an internal bridge network.

Clone or download this repository. From its directory, run [tls-smoke-test.sh](tls-smoke-test.sh).

```sh
sh ./tls-smoke-test.sh
```

The script generates a one-day fixture certificate and starts a persistent TLS 1.3 listener on an internal Docker network. It waits until port 8443 is listening before making either probe request. The listener ignores standard-input EOF, so detaching Docker leaves it available. The script publishes no host ports and contacts only the disposable endpoint. It removes the server, network, keys, and temporary files on exit.

The script generates a five-minute local approval. It fills in a fresh UUID and UTC expiration for this endpoint.

```json
{
  "ipv4": "10.231.53.4",
  "hostname": "demo.test",
  "endpointId": "e358a858-b0b6-4b07-be3d-a01a40a5e005",
  "expiresAt": "YYYY-MM-DDTHH:MM:SS.mmmZ",
  "port": 8443
}
```

The example timestamp is a placeholder. If Docker reports a subnet overlap, edit `subnet` and `endpoint` in the downloaded script to use an unused private network and a reachable address within it.

### Read both results

The probe records the TLS handshake in both cases. The `--ca` option uses the fixture's public certificate to establish trust for that run. Running without `--ca` leaves the fixture outside the image's standard trust store.

| Output file | With fixture `--ca` | `status` | `tls.version` / `tls.keyExchangeGroup` | `certificate.nameMatches` | `certificate.chainTrusted` |
| --- | --- | --- | --- | --- | --- |
| `tls-review-without-ca.json` | No | `observed` | `TLSv1.3` / `X25519` | `true` | `false` |
| `tls-review-with-ca.json` | Yes | `observed` | `TLSv1.3` / `X25519` | `true` | `true` |

Both reviewed files use the same opaque endpoint reference. The fixture hostname, IP address, and raw certificate stay on the local test runner. For your own approved endpoint, review the output before using **Import TLS observations** in Cryptographic Posture.
