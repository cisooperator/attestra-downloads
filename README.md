# Attestra customer downloads

CISO Operator publishes signed container images for Attestra Cryptographic Posture. Anyone can pull them from GitHub Container Registry without a registry account. Both images support Linux AMD64 and ARM64.

| Image | Use | Release |
| --- | --- | --- |
| Attestra CBOM Collector | Process selected cryptographic inventories and observations offline for review and import. | [0.3.2](https://github.com/orgs/cisooperator/packages/container/attestra-cbom-collector/1707167510?tag=0.3.2) |
| Attestra Private TLS Probe | Observe the certificate and TLS settings of one approved private endpoint from your environment. | [0.3.2](https://github.com/orgs/cisooperator/packages/container/attestra-net-probe/1707168097?tag=0.3.2) |

- [Docker CBOM quickstart](CBOM-QUICKSTART.md) uses a pinned upstream scanner and a disposable certificate to produce an importable CycloneDX file.
- [Private TLS quickstart](TLS-QUICKSTART.md) explains approved endpoints and shows a local test.

## Verify and pull

Install Docker and Cosign on a machine you control. Save the [Attestra release verification key](attestra-cpm-release.pub) to your current directory. You can also download the same key in Attestra under **Cryptographic Posture → Overview → Customer images**.

Set the reference for the image you need. Each reference includes the release digest so your pull selects the exact signed image.

```sh
COLLECTOR='ghcr.io/cisooperator/attestra-cbom-collector@sha256:137411cc3cd6dec307f18b1e4610a9d8f1e5d5bd94fd348028ea39ed26e935b4'
TLS_PROBE='ghcr.io/cisooperator/attestra-net-probe@sha256:15bc701df735aab6ca3a72f65f0ff479001faa7e7447a1b0619591ee8eb07e7e'
```

To get the collector:

```sh
cosign verify --key attestra-cpm-release.pub --insecure-ignore-tlog "$COLLECTOR" &&
  docker pull "$COLLECTOR"
```

To get the probe:

```sh
cosign verify --key attestra-cpm-release.pub --insecure-ignore-tlog "$TLS_PROBE" &&
  docker pull "$TLS_PROBE"
```

Cosign verifies each digest and signature against the published release key. These releases use key-based verification without a transparency log entry. Each pull runs only after its signature check succeeds.

## Use the results in Attestra

1. For a CBOM inventory, produce CycloneDX JSON with your approved upstream tool. Process only the selected export with the collector and run the collector with Docker networking disabled.
2. For private TLS evidence, use a local, time-bounded approval for the exact endpoint. Run the probe in your environment and process its export with the offline collector. Keep approval files and endpoint mappings local.
3. Review the collector output. In your Attestra workspace, open **Cryptographic Posture** and select **Import CBOM** or **Import TLS observations** for the reviewed JSON.

Collect and import distinct evidence sources separately to make findings easier to triage. Use a generic filename such as `bundled-ca-store.cdx.json` or `dependency-fixtures.cdx.json` for each CBOM. Attestra uses the uploaded filename as the import run’s source label and deduplicates matching sanitized assets within a business system. Use **Import TLS observations** for private handshake results. Keep hostnames, customer names, and local paths out of those labels.

Use your Attestra support channel for product or release questions. Keep customer artifacts and credentials out of public GitHub posts.
