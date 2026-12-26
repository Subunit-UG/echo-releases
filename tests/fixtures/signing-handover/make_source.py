#!/usr/bin/env python3
"""Write a synthetic source tree with the bundle settings that scripts/signing/ expects.

usage: make_source.py <new directory> <version>

Public test data only. The rehearsal in release-contract.yml adds real program files.
"""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import shutil
import sys


ROOT = Path(__file__).resolve().parents[3]
SIGNING = ROOT / "scripts" / "signing"
ICONS = ROOT / "tests/fixtures/app-icon/Fixture.app/Contents/Resources"


def make_source(source: Path, version: str) -> None:
    tauri = source / "src-tauri"
    release = tauri / "target/release"
    mac_release = tauri / "target/aarch64-apple-darwin/release"
    for directory in (tauri / "icons", release / "bundle/appimage", mac_release):
        directory.mkdir(parents=True)
    config = json.loads((SIGNING / "tauri.conf.json").read_text(encoding="utf-8"))
    config["version"] = version
    # None of these may reach the sign job or stop it.
    config["build"] = {"beforeBuildCommand": "exit 1", "frontendDist": "../dist"}
    config["bundle"].update({"targets": "all", "shortDescription": "synthetic"})
    config["bundle"]["icon"] = ["icons/32x32.png", "icons/app.icns", "icons/app.car", "icons/icon.ico"]
    (tauri / "tauri.conf.json").write_text(json.dumps(config), encoding="utf-8")
    (tauri / "Cargo.toml").write_text(f'[package]\nname = "echo"\nversion = "{version}"\n', encoding="utf-8")
    shutil.copyfile(SIGNING / "entitlements.plist", tauri / "entitlements.plist")
    shutil.copyfile(SIGNING / "package-lock.json", source / "package-lock.json")
    shutil.copyfile(ICONS / "fixture.icns", tauri / "icons/app.icns")
    shutil.copyfile(ICONS / "Assets.car", tauri / "icons/app.car")
    (tauri / "Info.plist").write_bytes(plistlib.dumps({"NSMicrophoneUsageDescription": "Synthetic"}))
    (release / "echo.exe").write_bytes(b"windows program")
    (release / f"bundle/appimage/echo_{version}_amd64.AppImage").write_bytes(b"linux program")
    (mac_release / "echo").write_bytes(b"macos program")


if __name__ == "__main__":
    make_source(Path(sys.argv[1]), sys.argv[2])
