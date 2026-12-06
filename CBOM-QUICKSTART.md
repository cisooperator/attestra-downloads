# Docker CBOM quickstart

Create a CycloneDX inventory from one disposable certificate, process it with the Attestra collector, then review the file for import. This example uses [CBOMkit Theia 1.1.2](https://github.com/cbomkit/cbomkit-theia/releases/tag/v1.1.2) with its certificate plugin, which inventories certificate files in a selected directory.

Use Docker, Cosign, `openssl`, and `jq` on a machine you control. Allow 512 MiB of free disk space for the two downloaded images and this sample. The scanner uses a 64 MiB temporary filesystem. Use a private scratch directory that Docker can mount and that has room for your raw exports and reviewed output.

## 1. Pull and prepare

[Verify and pull the collector](README.md#verify-and-pull) first. Run the commands below in the same shell so `COLLECTOR` still contains the verified image reference.

```sh
THEIA='ghcr.io/cbomkit/cbomkit-theia@sha256:46a72eadc9849b919fc4c72e1c851f9783e03c35db8fad49ba99341ac97f8dea'
docker pull "$THEIA"

umask 077
scratch=$(mktemp -d "${PWD}/attestra-cbom.XXXXXX")
mkdir "$scratch/demo" "$scratch/raw" "$scratch/review"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=cbom-example.invalid' \
  -keyout /dev/null -out "$scratch/demo/example.crt"
```

The scanner receives only the directory containing the disposable public certificate. For your own inventory, mount just the business-system or artifact directory you have approved for collection.

## 2. Build and check the CBOM

Define these functions in the same shell. The raw CBOM and scanner diagnostics stay in `raw/`. The output check requires one parseable CycloneDX 1.6 or 1.7 JSON object with at least one cryptographic asset. It also rejects error-level diagnostics, including traversal failures that return exit code zero.

```sh
scan_cbom() {
  (
    set -eu
    input=$1
    label=$2
    raw="$scratch/raw/$label.cdx.json"
    log="$scratch/raw/$label.log"

    if ! docker run --rm --pull never --network none --read-only --cap-drop ALL \
      --security-opt no-new-privileges=true --user "$(id -u):$(id -g)" \
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --env HOME=/tmp \
      --mount "type=bind,source=$input,target=/input,readonly" \
      "$THEIA" dir /input -p certificates > "$raw" 2> "$log"; then
      printf 'Theia failed. Review %s locally.\n' "$log" >&2
      exit 1
    fi

    if grep -Eqi 'level="?(error|fatal|panic)(["[:space:]]|$)|traversal error' "$log"; then
      printf 'Theia reported a scan error. Review %s locally.\n' "$log" >&2
      exit 1
    fi

    if ! jq -se 'length == 1 and (.[0] |
        .bomFormat == "CycloneDX" and
        (.specVersion == "1.6" or .specVersion == "1.7") and
        ((.components | type) == "array") and
        any(.components[]; .type == "cryptographic-asset"))' "$raw" > /dev/null; then
      printf 'Expected CycloneDX JSON with cryptographic assets. Review %s locally.\n' "$log" >&2
      exit 1
    fi

    if [ "$(wc -c < "$raw")" -gt 2097152 ]; then
      printf 'The CBOM exceeds 2 MiB. Scan smaller input groups before collecting.\n' >&2
      exit 1
    fi
  )
}

collect_cbom() {
  (
    set -eu
    label=$1
    shift
    docker run --rm --pull never --network none --read-only --cap-drop ALL \
      --security-opt no-new-privileges=true --user "$(id -u):$(id -g)" \
      --mount "type=bind,source=$scratch/raw/$label.cdx.json,target=/input/bom.cdx.json,readonly" \
      --mount "type=bind,source=$scratch/review,target=/output" \
      "$COLLECTOR" --cbom /input/bom.cdx.json --output "/output/$label.cdx.json" "$@"
  )
}

scan_cbom "$scratch/demo" demo &&
  collect_cbom demo &&
  jq '{bomFormat, specVersion, assetTypes: ([.components[].cryptoProperties.assetType] | unique)}' \
    "$scratch/review/demo.cdx.json"
```

Theia emits a CycloneDX 1.6 CBOM for this sample. The collector writes `review/demo.cdx.json` as CycloneDX 1.7, with a `certificate` asset and associated cryptographic metadata. Review the sanitized file. In Attestra, open **Cryptographic Posture → Import CBOM** and select the reviewed file. Keep the raw export and diagnostics local.

## 3. Split inventories that exceed 2 MiB

The collector accepts **2 MiB (2,097,152 bytes) per input file**. Break a large inventory into independently scanned directories so each produces a complete JSON document. Run the collector separately for each group. This also keeps each run within the maximum of 1,000 distinct sanitized assets and lets you see each evidence source as a separate import.

Try the split workflow with one synthetic CA-store directory and one synthetic dependency test-fixture directory. The collector's `--source-category` option sets the category for the selected assets. Use it when you can verify that the entire group belongs to that category. Leave it off for unclassified assets.

```sh
mkdir "$scratch/ca-inventory" "$scratch/dependency-fixtures"
cp "$scratch/demo/example.crt" "$scratch/ca-inventory/ca-example.crt"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -subj '/CN=dependency-example.invalid' \
  -keyout /dev/null -out "$scratch/dependency-fixtures/test-example.crt"

scan_cbom "$scratch/ca-inventory" bundled-ca-store &&
  collect_cbom bundled-ca-store --source-category bundled-ca-store &&
  scan_cbom "$scratch/dependency-fixtures" dependency-fixtures &&
  collect_cbom dependency-fixtures --source-category dependency-test-fixture &&
  wc -c "$scratch/review/bundled-ca-store.cdx.json" \
        "$scratch/review/dependency-fixtures.cdx.json"
```

Confirm the collector wrote the allowlisted `attestra:source-category` property on the sanitized assets.

```sh
jq -r '[.components[].properties[]? |
        select(.name == "attestra:source-category") | .value] | unique[]' \
  "$scratch/review/bundled-ca-store.cdx.json" \
  "$scratch/review/dependency-fixtures.cdx.json"
```

Expect `bundled-ca-store` for the first file and `dependency-test-fixture` for the second. Attestra uses this property to categorize evidence. The generic uploaded filename labels the import run.

Import the two reviewed files separately. If a group still exceeds an input or output limit, divide that group into smaller directories and rescan.
