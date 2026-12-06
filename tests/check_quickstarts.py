"""Check the public quickstart examples without starting Docker or making TLS connections."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def check_approval_parser():
    document = (ROOT / "TLS-QUICKSTART.md").read_text(encoding="utf-8")
    snippet = re.search(r"^python3 - approval\.json <<'PY'\n(.*?)\nPY$", document, re.MULTILINE | re.DOTALL)
    assert snippet, "Missing the local approval validator"

    deny_network = """import socket
def fail_network(*args, **kwargs):
    raise AssertionError("The approval validator attempted networking.")
socket.socket = socket.create_connection = socket.getaddrinfo = fail_network
"""
    expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
    approval = {
        "ipv4": "10.231.53.4",
        "hostname": "demo.test",
        "endpointId": "e358a858-b0b6-4b07-be3d-a01a40a5e005",
        "expiresAt": expiry.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "port": 8443,
    }
    valid = json.dumps(approval)
    unknown = "synthetic-unrecognized-field"
    valid_message = "Approval fields are valid. This check did not test network reachability or certificate trust."
    cases = (
        ("valid approval", valid, 0, valid_message),
        ("duplicate known field", valid[:-1] + ', "port": 8443}', 1, "port: include this field only once."),
        (
            "duplicate unknown field",
            valid[:-1] + f', "{unknown}": 1, "{unknown}": 1}}',
            1, "Approval JSON contains a repeated field.",
        ),
        ("single unknown field", valid[:-1] + f', "{unknown}": 1}}', 1, "Approval JSON contains an unexpected field."),
    )
    with TemporaryDirectory() as scratch:
        path = Path(scratch) / "approval.json"
        for case, raw, expected_exit, expected_message in cases:
            path.write_text(raw, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-", path.name], cwd=scratch,
                input=deny_network + snippet[1], text=True, capture_output=True, timeout=10,
            )
            assert result.returncode == expected_exit, f"{case}: exit status {result.returncode}"
            expected_output = ("", expected_message) if expected_exit else (expected_message, "")
            assert (result.stdout.strip(), result.stderr.strip()) == expected_output, f"{case}: unexpected diagnostic"
    print("Approval parser accepted the valid fixture and rejected repeated and unknown keys.")


def check_image_references():
    guide = (ROOT / "README.md").read_text(encoding="utf-8")
    smoke = (ROOT / "tls-smoke-test.sh").read_text(encoding="utf-8")
    for guide_key, smoke_key, package in (
        ("COLLECTOR", "collector", "attestra-cbom-collector"),
        ("TLS_PROBE", "probe", "attestra-net-probe"),
    ):
        reference = rf"(ghcr\.io/cisooperator/{package}@sha256:[a-f0-9]{{64}})"
        documented = re.findall(rf"^{guide_key}='{reference}'$", guide, re.MULTILINE)
        scripted = re.findall(rf"^{smoke_key}='{reference}'$", smoke, re.MULTILINE)
        assert len(documented) == 1 and documented == scripted, f"{package}: quickstart digest pins differ"
    print("Both digest pins match in the download guide and smoke script.")


if __name__ == "__main__":
    check_approval_parser()
    check_image_references()
