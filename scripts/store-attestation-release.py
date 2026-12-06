#!/usr/bin/env python3
"""Transfer native verification evidence between jobs and publish signed JSON."""

import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import store_attestation as attest


SCRIPTS = Path(__file__).resolve().parent
PLATFORMS = ("macos", "windows")


def gh(repo, route, *options, stdout=subprocess.PIPE, timeout=120):
    return subprocess.run(
        ["gh", "api", f"repos/{repo}/{route}", *options],
        stdout=stdout, stderr=subprocess.PIPE, check=True, timeout=timeout,
    ).stdout


def inventory(repo, tag, expected_id):
    release = json.loads(gh(repo, f"releases/tags/{tag}"))
    release_id = release.get("id")
    attest.require(type(release_id) is int and release_id > 0 and release.get("tag_name") == tag
                   and release.get("draft") is False, "expected a published release for the tag")
    attest.require(not expected_id or str(release_id) == expected_id, "release ID differs")
    pages = json.loads(gh(repo, f"releases/{release_id}/assets?per_page=100", "--paginate", "--slurp"))
    assets = {}
    seen = set()
    for page in pages:
        for asset in page:
            name, asset_id = asset["name"], asset["id"]
            attest.require(type(asset_id) is int and asset_id > 0 and asset_id not in seen,
                           "invalid or duplicate release asset ID")
            attest.require(name not in assets, "duplicate release asset name")
            assets[name] = asset
            seen.add(asset_id)
    return release_id, assets


def native_inventory(assets, platform):
    result = {}
    for name, asset in assets.items():
        if not attest.native_name(name, platform):
            continue
        attest.require(attest.NAME.fullmatch(name) and asset["state"] == "uploaded"
                       and type(asset["size"]) is int and 0 < asset["size"] <= 2 * 1024**3,
                       "invalid native release asset")
        result[name] = {"id": asset["id"], "size": asset["size"], "digest": asset.get("digest")}
    attest.require(result and len(result) == len({name.casefold() for name in result}),
                   "missing or conflicting native release assets")
    return result


def fetch(args):
    release_id, assets = inventory(args.repo, args.tag, args.release_id)
    native = native_inventory(assets, args.platform)
    directory = args.directory / "native"
    directory.mkdir(parents=True)
    records = []
    for name, asset in native.items():
        path = directory / name
        with path.open("xb") as output:
            gh(args.repo, f"releases/assets/{asset['id']}", "-H", "Accept: application/octet-stream",
               stdout=output, timeout=600)
        record = attest.file_record(path)
        attest.require(record["size"] == asset["size"], f"download size mismatch: {name}")
        attest.require(asset["digest"] in (None, f"sha256:{record['sha256']}"),
                       f"download digest mismatch: {name}")
        records.append(record)
    proof = {"release_id": release_id, "native": native, "records": records}
    (args.directory / "snapshot.json").write_text(json.dumps(proof), encoding="utf-8")


def emit(args):
    proof = json.loads((args.directory / "snapshot.json").read_text(encoding="utf-8"))
    document = attest.build(args.platform, args.tag[1:], args.directory / "native")
    attest.require(sorted(proof.pop("records"), key=lambda item: item["name"]) == document["assets"],
                   "native files changed during platform verification")
    proof["document"] = document
    attest.encode_document(document)
    encoded = base64.b64encode(json.dumps(proof, separators=(",", ":")).encode()).decode("ascii")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write(f"proof={encoded}\n")


def reviewed_documents(args, release_id, assets):
    documents = {}
    for platform in PLATFORMS:
        payload = os.environ.get(f"{platform.upper()}_PROOF")
        if not payload:
            continue
        proof = json.loads(base64.b64decode(payload, validate=True))
        document = proof["document"]
        attest.validate(document, platform, args.tag[1:])
        native = native_inventory(assets, platform)
        attest.require(proof["release_id"] == release_id and proof["native"] == native,
                       f"{platform} release asset inventory changed")
        attest.require({record["name"]: record["size"] for record in document["assets"]}
                       == {name: asset["size"] for name, asset in native.items()},
                       f"{platform} attestation does not cover the release inventory")
        for record in document["assets"]:
            attest.require(native[record["name"]]["digest"] in (None, f"sha256:{record['sha256']}"),
                           f"release digest mismatch: {record['name']}")
        documents[attest.document_name(platform, args.tag[1:])] = attest.encode_document(document)
    attest.require(documents, "no successful platform verification")
    return documents


def prepared_release(args):
    release_id, assets = inventory(args.repo, args.tag, args.release_id)
    attest.require(args.replace or not any(name.lower().startswith("attest-") for name in assets),
                   "release already has attestation assets; enable ersetzen to replace")
    return release_id, assets, reviewed_documents(args, release_id, assets)


def stage(args):
    _, _, documents = prepared_release(args)
    args.directory.mkdir(parents=True)
    for name, payload in documents.items():
        (args.directory / name).write_bytes(payload)


def verify_signatures(directory, documents, config=SCRIPTS / "store-attestation-tauri.conf.json"):
    spec = importlib.util.spec_from_file_location("updater_signatures", SCRIPTS / "verify-updater-signatures.py")
    updater = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(updater)
    public_key = directory / "updater.pub"
    public_key.write_bytes(updater.decode_public_key(config))
    for name, payload in documents.items():
        path = directory / name
        attest.require(path.read_bytes() == payload, f"staged attestation changed: {name}")
        signature = path.with_suffix(".json.sig")
        decoded = path.with_suffix(".json.minisig")
        decoded.write_bytes(updater.decode_signature(signature, name))
        subprocess.run(["minisign", "-V", "-q", "-p", str(public_key), "-m", str(path),
                        "-x", str(decoded)], check=True)


def publish(args):
    release_id, assets, documents = prepared_release(args)
    verify_signatures(args.directory, documents)
    uploaded = {}
    for name in documents:
        signature = f"{name}.sig"
        # Remove the old JSON first and publish the new JSON only after its signature.
        for filename in (name, signature):
            if filename in assets:
                gh(args.repo, f"releases/assets/{assets[filename]['id']}", "--method", "DELETE")
        for filename in (signature, name):
            path = args.directory / filename
            result = subprocess.run(
                [sys.executable, str(SCRIPTS / "upload-release-asset.py"), args.repo,
                 str(release_id), filename, str(path)],
                stdout=subprocess.PIPE, check=True,
            )
            uploaded[filename] = (json.loads(result.stdout)["id"], path.stat().st_size)

    _, final = inventory(args.repo, args.tag, str(release_id))
    reviewed_documents(args, release_id, final)
    for name, (asset_id, size) in uploaded.items():
        asset = final.get(name, {})
        attest.require(asset.get("id") == asset_id and asset.get("size") == size
                       and asset.get("state") == "uploaded", f"uploaded asset not found: {name}")
        print(f"Published {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("fetch", "emit", "stage", "publish"))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--platform", choices=PLATFORMS)
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--release-id", default=os.environ.get("EXPECTED_RELEASE_ID", ""))
    args = parser.parse_args()
    try:
        attest.require(args.tag.startswith("v") and attest.VERSION.fullmatch(args.tag[1:]),
                       "expected release tag vX.Y.Z")
        attest.require(not args.release_id or re.fullmatch(r"[1-9][0-9]*", args.release_id),
                       "expected a positive numeric release ID")
        if args.command in ("fetch", "emit"):
            attest.require(args.platform is not None, "platform is required")
        if args.command != "emit":
            attest.require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo),
                           "expected repository OWNER/REPO")
        commands = {"fetch": fetch, "emit": emit, "stage": stage, "publish": publish}
        commands[args.command](args)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
