#!/usr/bin/env python3
"""Hand the unsigned build over to the signing job as a fixed list of files.

The build job runs private code and holds no signing authority. The signing job
holds the authority and never sees the source. Between them travel only the
files listed in FILES. Everything else the bundler needs comes from
``scripts/signing/`` in this repository, never from the handover.

``check``   compares the bundle settings of a source tree with that template and
            fails on every setting the signing job would silently drop.
``pack``    repeats the check and writes the listed files into one archive.
``unpack``  rebuilds the bundle workspace on a fresh runner from the archive
            and the template.

Messages name setting keys and file names only, never values from the source.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import plistlib
import re
import shutil
import stat
import sys
import tomllib
import zipfile


TEMPLATE = Path(__file__).resolve().parent / "signing"
CLI = "node_modules/@tauri-apps/cli"
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?")
PRINTABLE_KEY = re.compile(r"[A-Za-z0-9$][A-Za-z0-9-]{0,63}")
PLIST_KEY = re.compile(r"[A-Za-z0-9]{1,64}")
MAX_FILE = 400 * 1024 * 1024
MAX_PLIST = 64 * 1024

RELEASE = "src-tauri/target/release"
MAC_RELEASE = "src-tauri/target/aarch64-apple-darwin/release"
# archive name -> (path below the workspace, file mode)
FILES = {
    "linux": {"echo.AppImage": (RELEASE + "/bundle/appimage/echo_{version}_amd64.AppImage", 0o755)},
    "windows": {"echo.exe": (RELEASE + "/echo.exe", 0o755)},
    "macos": {
        "echo": (MAC_RELEASE + "/echo", 0o755),
        "icon.icns": ("src-tauri/icons/icon.icns", 0o644),
        "Assets.car": ("src-tauri/icons/Assets.car", 0o644),
        "Info.plist": ("src-tauri/Info.plist", 0o644),
    },
}
# Settings without effect on the files the signing job produces, or replaced there:
# icons travel as files, entitlements are compared by content, and the signing job
# brings its own identity and sign command.
IGNORED_BUNDLE_KEYS = {
    "targets", "icon", "license", "shortDescription", "longDescription",
    "linux", "iOS", "android", "macOS", "windows",
}
IGNORED_PLATFORM_KEYS = {
    "macOS": {"signingIdentity", "entitlements"},
    "windows": {"wix", "certificateThumbprint", "digestAlgorithm", "timestampUrl", "tsp", "signCommand"},
}


class HandoverError(ValueError):
    """The handover would lose or change something; the message is safe to print."""


def printable(key: object) -> str:
    return key if isinstance(key, str) and PRINTABLE_KEY.fullmatch(key) else "<key>"


def read_object(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise HandoverError(f"{label} is missing or not valid JSON") from None
    if not isinstance(value, dict):
        raise HandoverError(f"{label} is not an object")
    return value


def merge_patch(target: object, patch: object) -> object:
    """RFC 7396, as Tauri merges tauri.<platform>.conf.json into tauri.conf.json."""
    if not isinstance(patch, dict):
        return patch
    result = dict(target) if isinstance(target, dict) else {}
    for key, value in patch.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = merge_patch(result.get(key), value)
    return result


def source_config(tauri: Path, platform: str) -> dict:
    if any(tauri.glob("tauri*.json5")) or any(tauri.glob("Tauri*.toml")):
        raise HandoverError("only JSON Tauri configuration files are supported")
    config: object = read_object(tauri / "tauri.conf.json", "tauri.conf.json")
    override = tauri / f"tauri.{platform}.conf.json"
    if override.exists():
        config = merge_patch(config, read_object(override, override.name))
    assert isinstance(config, dict)
    return config


def section(value: object, *path: str) -> dict:
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def differing_keys(source: dict, template: dict, prefix: str, ignored: set[str]) -> list[str]:
    def setting(config: dict, key: str) -> object:
        value = config.get(key)
        return None if value in ([], {}, "") else value

    keys = [key for key in {**template, **source} if key not in ignored]
    return [f"{prefix}{printable(key)}" for key in keys if setting(source, key) != setting(template, key)]


def load_plist(path: Path, label: str) -> dict:
    try:
        if path.stat().st_size > MAX_PLIST:
            raise HandoverError(f"{label} is too large")
        value = plistlib.loads(path.read_bytes())
    except HandoverError:
        raise
    except Exception:  # plistlib raises several unrelated types for malformed input
        raise HandoverError(f"{label} is missing or not a valid property list") from None
    if not isinstance(value, dict):
        raise HandoverError(f"{label} is not a dictionary")
    return value


def check_plist_additions(additions: dict, version: str) -> None:
    """Free text such as usage descriptions passes; identity and launch settings do not."""
    template = read_object(TEMPLATE / "tauri.conf.json", "signing template")
    fixed = {
        "CFBundleIdentifier": template["identifier"],
        "CFBundleExecutable": template["productName"],
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSEnvironment": None,
    }
    for key, value in additions.items():
        # Suffixes such as "-macos" select another value for the same key.
        if not isinstance(key, str) or not PLIST_KEY.fullmatch(key):
            raise HandoverError("Info.plist contains an unsupported key")
        if key in fixed and value != fixed[key]:
            raise HandoverError(f"Info.plist must not set {key}")


def check_source(source: Path, platform: str) -> dict:
    """Return the effective source configuration, or fail on everything the template lacks."""
    tauri = source / "src-tauri"
    config = source_config(tauri, platform)
    template = read_object(TEMPLATE / "tauri.conf.json", "signing template")

    names = ("productName", "identifier", "mainBinaryName")
    differences = [name for name in names if config.get(name) != template.get(name)]
    differences += differing_keys(
        section(config, "bundle"), section(template, "bundle"), "bundle.", IGNORED_BUNDLE_KEYS
    )
    key = {"macos": "macOS", "windows": "windows"}[platform]
    differences += differing_keys(
        section(config, "bundle", key), section(template, "bundle", key), f"bundle.{key}.", IGNORED_PLATFORM_KEYS[key]
    )
    if platform == "macos":
        entitlements = section(config, "bundle", "macOS").get("entitlements")
        if not isinstance(entitlements, str) or load_plist(tauri / entitlements, "entitlements") != load_plist(
            TEMPLATE / "entitlements.plist", "signing entitlements"
        ):
            differences.append("bundle.macOS.entitlements")
    # A hook would run in the build job on Linux only; the signing job runs no source command.
    if section(config, "build").get("beforeBundleCommand"):
        differences.append("build.beforeBundleCommand")
    if section(config, "plugins", "updater").get("pubkey") != template["plugins"]["updater"]["pubkey"]:
        differences.append("plugins.updater.pubkey")
    if section(config, "plugins", "deep-link", "desktop") != template["plugins"]["deep-link"]["desktop"]:
        differences.append("plugins.deep-link.desktop")

    # The bundler also ships every further binary target of the package.
    try:
        manifest = tomllib.loads((tauri / "Cargo.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise HandoverError("Cargo.toml is missing or not valid TOML") from None
    binaries = [entry.get("name") for entry in manifest.get("bin", []) if isinstance(entry, dict)]
    if section(manifest, "package").get("name") != "echo" or set(binaries) - {"echo"} or (tauri / "src/bin").exists():
        differences.append("Cargo.toml binary targets")
    if "homepage" in section(manifest, "package"):
        differences.append("Cargo.toml homepage")

    versions = [
        section(read_object(path, path.name), "packages", CLI).get("version")
        for path in (source / "package-lock.json", TEMPLATE / "package-lock.json")
    ]
    if versions[0] != versions[1]:
        differences.append(f"{CLI} version (signing job: {versions[1]})")
    if differences:
        raise HandoverError(
            "the source sets bundle options that scripts/signing/ does not carry: " + ", ".join(differences)
        )
    return config


def source_files(source: Path, platform: str, version: str) -> dict[str, Path]:
    files = {name: source / path.format(version=version) for name, (path, _) in FILES[platform].items()}
    if platform == "linux":
        return files
    config = check_source(source, platform)
    if platform == "macos":
        icons = section(config, "bundle").get("icon")
        for name in ("icon.icns", "Assets.car"):
            # The bundler takes the first entry of each kind.
            suffix = Path(name).suffix
            match = next((i for i in icons or [] if isinstance(i, str) and i.endswith(suffix)), None)
            if match is None:
                raise HandoverError(f"bundle.icon has no {suffix} file")
            files[name] = source / "src-tauri" / match
        check_plist_additions(load_plist(files["Info.plist"], "Info.plist"), version)
    return files


def pack(source: Path, platform: str, version: str, output: Path) -> None:
    files = source_files(source, platform, version)
    for name, path in files.items():
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_FILE:
            raise HandoverError(f"{name} is missing, empty, too large or not a regular file")
    with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as archive:
        for name, path in files.items():
            archive.write(path, name)


def unpack(archive_path: Path, platform: str, version: str, destination: Path) -> None:
    root = destination / "src-tauri"
    if root.exists() or root.is_symlink():
        raise HandoverError("the bundle workspace already exists")
    expected = FILES[platform]
    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = archive.infolist()
            # Names from the archive are only compared, never used as a path.
            if sorted(member.filename for member in members) != sorted(expected):
                raise HandoverError("the handover does not contain exactly the expected files")
            for member in members:
                relative, mode = expected[member.filename]
                kind = stat.S_IFMT(member.external_attr >> 16)
                if kind not in (0, stat.S_IFREG) or not 0 < member.file_size <= MAX_FILE:
                    raise HandoverError(f"{member.filename} is empty, too large or not a regular file")
                target = destination / relative.format(version=version)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as reader, target.open("xb") as writer:
                    shutil.copyfileobj(reader, writer)
                target.chmod(mode)
    except (OSError, zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError):
        raise HandoverError("the handover archive cannot be read") from None
    if platform == "linux":
        return
    config = read_object(TEMPLATE / "tauri.conf.json", "signing template")
    if platform == "macos":
        info = root / "Info.plist"
        additions = load_plist(info, "Info.plist")
        check_plist_additions(additions, version)
        info.write_bytes(plistlib.dumps(additions, sort_keys=False))
        shutil.copyfile(TEMPLATE / "entitlements.plist", root / "entitlements.plist")
    config["version"] = version
    (root / "tauri.conf.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    shutil.copyfile(TEMPLATE / "Cargo.toml", root / "Cargo.toml")
    (root / "src").mkdir()
    (root / "src/main.rs").write_text("fn main() {}\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name, paths in (("check", ["--source"]), ("pack", ["--source", "--output"]),
                        ("unpack", ["--input", "--destination"])):
        command = commands.add_parser(name)
        command.add_argument("--tag", required=True)
        if name != "check":
            command.add_argument("--platform", choices=sorted(FILES), required=True)
        for path in paths:
            command.add_argument(path, type=Path, required=True)
    args = parser.parse_args()
    try:
        version = args.tag.removeprefix("v")
        if not args.tag.startswith("v") or not VERSION.fullmatch(version):
            raise HandoverError("the release tag is malformed")
        if args.command == "check":
            for platform in ("macos", "windows"):
                check_source(args.source, platform)
            check_plist_additions(load_plist(args.source / "src-tauri/Info.plist", "Info.plist"), version)
        elif args.command == "pack":
            pack(args.source, args.platform, version, args.output)
        else:
            unpack(args.input, args.platform, version, args.destination)
    except HandoverError as error:
        print(f"::error::Release handover: {error}")
        return 1
    except Exception:  # an unexpected error could quote private paths or contents
        print("::error::Release handover failed; details withheld")
        return 1
    print(f"PASS release handover {args.command}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
