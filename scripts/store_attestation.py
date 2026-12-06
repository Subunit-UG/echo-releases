#!/usr/bin/env python3
"""Build or verify a Store-Importer attestation against local native assets."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys


MAX_DOCUMENT = 1024**2
FLAGS = {"macos": "notarized", "windows": "authenticode"}
SUFFIXES = {"macos": (".dmg", ".app.tar.gz"), "windows": ("-setup.exe", ".msi")}
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
SHA256 = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,180}")
UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|\+00:00)")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def document_name(platform, version):
    return f"attest-{platform}-{version}.json"


def native_name(name, platform):
    return name.lower().endswith(SUFFIXES[platform])


def file_record(path):
    require(not path.is_symlink() and path.is_file(), f"expected a regular file: {path.name}")
    with path.open("rb") as stream:
        return {
            "name": path.name,
            "size": path.stat().st_size,
            "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
        }


def local_assets(directory, platform):
    return [
        file_record(path)
        for path in sorted(directory.iterdir())
        if native_name(path.name, platform)
    ]


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def decode_document(payload):
    require(0 < len(payload) <= MAX_DOCUMENT, "attestation exceeds the JSON size limit or is empty")
    return json.loads(payload.decode("utf-8"), object_pairs_hook=unique_fields)


def validate(document, platform, version, directory=None):
    require(VERSION.fullmatch(version), "expected version X.Y.Z")
    flag = FLAGS[platform]
    require(type(document) is dict and set(document) == {
        "product", "version", "platform", "timestamp", "assets", flag,
    }, "unexpected or missing attestation fields")
    require(document["product"] == "echo" and document["version"] == version
            and document["platform"] == platform, "attestation identity mismatch")
    require(document[flag] is True, f"{flag} must be true")
    timestamp = document["timestamp"]
    require(type(timestamp) is str and UTC_TIMESTAMP.fullmatch(timestamp), "expected ISO-8601 UTC timestamp")
    datetime.fromisoformat(timestamp.replace("Z", "+00:00"))

    assets = document["assets"]
    require(type(assets) is list and assets, "expected a non-empty asset list")
    names = set()
    for asset in assets:
        require(type(asset) is dict and set(asset) == {"name", "size", "sha256"}, "invalid asset fields")
        name = asset["name"]
        require(type(name) is str and NAME.fullmatch(name) and native_name(name, platform),
                "invalid native asset name")
        require(name.casefold() not in names, f"duplicate asset name: {name}")
        names.add(name.casefold())
        require(type(asset["size"]) is int and asset["size"] > 0, f"invalid size: {name}")
        require(type(asset["sha256"]) is str and SHA256.fullmatch(asset["sha256"]), f"invalid SHA-256: {name}")
    if directory is not None:
        require(sorted(assets, key=lambda asset: asset["name"]) == local_assets(directory, platform),
                "native assets, sizes or SHA-256 hashes differ")


def encode_document(document):
    payload = (json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    require(len(payload) <= MAX_DOCUMENT, "attestation exceeds the JSON size limit")
    return payload


def build(platform, version, directory):
    document = {
        "product": "echo",
        "version": version,
        "platform": platform,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "assets": local_assets(directory, platform),
        FLAGS[platform]: True,
    }
    validate(document, platform, version)
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "verify"))
    parser.add_argument("--platform", required=True, choices=FLAGS)
    parser.add_argument("--version", required=True)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--json", required=True, type=Path)
    parser.add_argument("--verified-platform-trust", action="store_true",
                        help="confirm that the native platform checks passed on these files")
    args = parser.parse_args()
    try:
        if args.command == "build":
            require(args.verified_platform_trust, "native platform verification must pass before build")
            payload = encode_document(build(args.platform, args.version, args.directory))
            with args.json.open("xb") as output:
                output.write(payload)
        else:
            with args.json.open("rb") as source:
                document = decode_document(source.read(MAX_DOCUMENT + 1))
            validate(document, args.platform, args.version, args.directory)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
