#!/usr/bin/env python3
"""Transfer native verification evidence and publish attestations and DMG signatures."""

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


def download_native(repo, path, asset):
    with path.open("xb") as output:
        gh(repo, f"releases/assets/{asset['id']}", "-H", "Accept: application/octet-stream",
           stdout=output, timeout=600)
    record = attest.file_record(path)
    attest.require(record["size"] == asset["size"], f"download size mismatch: {path.name}")
    attest.require(asset.get("digest") in (None, f"sha256:{record['sha256']}"),
                   f"download digest mismatch: {path.name}")
    return record


def fetch(args):
    release_id, assets = inventory(args.repo, args.tag, args.release_id)
    native = native_inventory(assets, args.platform)
    directory = args.directory / "native"
    directory.mkdir(parents=True)
    records = [download_native(args.repo, directory / name, asset) for name, asset in native.items()]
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
    dmgs = []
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
            name = record["name"]
            digest = native[name]["digest"]
            is_dmg = platform == "macos" and name.lower().endswith(".dmg")
            attest.require(digest == f"sha256:{record['sha256']}" or (digest is None and not is_dmg),
                           f"release digest mismatch: {name}")
            if is_dmg:
                dmgs.append(record)
        documents[attest.document_name(platform, args.tag[1:])] = attest.encode_document(document)
    attest.require(documents, "no successful platform verification")
    return documents, dmgs


def prepared_release(args):
    release_id, assets = inventory(args.repo, args.tag, args.release_id)
    attest.require(args.replace or not any(name.lower().startswith("attest-") for name in assets),
                   "release already has attestation assets; enable ersetzen to replace")
    documents, dmgs = reviewed_documents(args, release_id, assets)
    dmg_signatures = {f"{record['name']}.sig".casefold() for record in dmgs}
    attest.require(args.replace or dmg_signatures.isdisjoint(name.casefold() for name in assets),
                   "release already has DMG signatures; enable ersetzen to replace")
    return release_id, assets, documents, dmgs


def stage(args):
    _, assets, documents, dmgs = prepared_release(args)
    dmg_directory = args.directory / "dmgs"
    dmg_directory.mkdir(parents=True)
    for record in dmgs:
        name = record["name"]
        downloaded = download_native(args.repo, dmg_directory / name, assets[name])
        attest.require(downloaded == record, f"download differs from macOS attestation: {name}")
    for name, payload in documents.items():
        (args.directory / name).write_bytes(payload)


def verify_signatures(directory, documents, config=SCRIPTS / "store-attestation-tauri.conf.json", *, dmgs=()):
    spec = importlib.util.spec_from_file_location("updater_signatures", SCRIPTS / "verify-updater-signatures.py")
    updater = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(updater)
    public_key = directory / "updater.pub"
    public_key.write_bytes(updater.decode_public_key(config))
    paths = []
    for name, payload in documents.items():
        path = directory / name
        attest.require(path.read_bytes() == payload, f"staged attestation changed: {name}")
        paths.append(path)
    for record in dmgs:
        path = directory / "dmgs" / record["name"]
        attest.require(attest.file_record(path) == record, f"staged DMG changed: {path.name}")
        paths.append(path)
    for path in paths:
        signature = path.with_name(f"{path.name}.sig")
        decoded = path.with_name(f"{path.name}.minisig")
        decoded.write_bytes(updater.decode_signature(signature, path.name))
        subprocess.run(["minisign", "-V", "-q", "-p", str(public_key), "-m", str(path),
                        "-x", str(decoded)], check=True)


def publish(args):
    release_id, assets, documents, dmgs = prepared_release(args)
    verify_signatures(args.directory, documents, dmgs=dmgs)
    uploaded = {}

    def upload(path):
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / "upload-release-asset.py"), args.repo,
             str(release_id), path.name, str(path)],
            stdout=subprocess.PIPE, check=True,
        )
        uploaded[path.name] = (json.loads(result.stdout)["id"], path.stat().st_size)

    for record in dmgs:
        signature = f"{record['name']}.sig"
        for name, asset in assets.items():
            if name.casefold() == signature.casefold():
                gh(args.repo, f"releases/assets/{asset['id']}", "--method", "DELETE")
        upload(args.directory / "dmgs" / signature)

    for name in documents:
        signature = f"{name}.sig"
        # Remove the old JSON first and publish the new JSON only after its signature.
        for filename in (name, signature):
            if filename in assets:
                gh(args.repo, f"releases/assets/{assets[filename]['id']}", "--method", "DELETE")
        for filename in (signature, name):
            upload(args.directory / filename)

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
