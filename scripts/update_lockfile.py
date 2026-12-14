#!/usr/bin/env python3
"""Update artifacts.lock.json from an upstream GitHub Release SHA256SUMS file.

Usage:
    ./scripts/update_lockfile.py --component core|bridge|hyperhdr --tag vX.Y.Z [--sums-file PATH]
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path


def _fetch_sums(repo: str, tag: str) -> str:
    url = f"https://github.com/{repo}/releases/download/{tag}/SHA256SUMS"
    req = urllib.request.Request(url, headers={"User-Agent": "HyperLED-lockfile-updater/2.4"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8")


def _parse_sums(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    hex_chars = frozenset("0123456789abcdefABCDEF")
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and len(parts[0]) == 64 and all(c in hex_chars for c in parts[0]):
            filename = parts[1].lstrip("*")
            out[filename] = parts[0].lower()
    return out


def update_lock_data(lock: dict, component: str, tag: str, sums: dict[str, str]) -> dict:
    if component not in lock:
        raise SystemExit(f"Component {component!r} not found in artifacts.lock.json")

    ver_clean = tag.lstrip("vV")
    section = lock[component]
    section["version"] = tag

    if component == "core":
        py_name = f"hyperled-core-python-{ver_clean}.tar.gz"
        ui_name = f"hyperled-ui-{ver_clean}.tar.gz"
        if py_name not in sums or ui_name not in sums:
            raise SystemExit(f"Missing expected core tarballs in SHA256SUMS: {sorted(sums)}")
        section["artifacts"]["python"] = {"filename": py_name, "sha256": sums[py_name]}
        section["artifacts"]["ui"] = {"filename": ui_name, "sha256": sums[ui_name]}
    elif component == "bridge":
        for arch in ("x86_64", "aarch64"):
            if arch not in section["artifacts"]:
                continue
            for variant, prefix in (("full", "hyperled-bridge-linux-"), ("kms", "hyperled-bridge-kms-linux-")):
                if variant not in section["artifacts"][arch]:
                    continue
                fname = f"{prefix}{arch}"
                if fname not in sums:
                    raise SystemExit(f"Missing expected bridge artifact {fname!r} in SHA256SUMS: {sorted(sums)}")
                section["artifacts"][arch][variant] = {"filename": fname, "sha256": sums[fname]}
    elif component == "hyperhdr":
        for arch in ("x86_64", "aarch64"):
            if arch not in section["artifacts"]:
                continue
            for key, ext in (("appimage", ".AppImage"), ("appdir_tar_zst", ".tar.zst")):
                if key not in section["artifacts"][arch]:
                    continue
                fname = f"HyperHDR-headless-linux-{arch}{ext}"
                if fname not in sums:
                    raise SystemExit(f"Missing expected hyperhdr artifact {fname!r} in SHA256SUMS: {sorted(sums)}")
                section["artifacts"][arch][key] = {"filename": fname, "sha256": sums[fname]}
        for key, fname in (("license", "LICENSE-HyperHDR"), ("third_party_licenses", "3RD_PARTY_LICENSES-HyperHDR")):
            if key not in section["artifacts"].get("common", {}):
                continue
            if fname not in sums:
                raise SystemExit(f"Missing expected hyperhdr file {fname!r} in SHA256SUMS: {sorted(sums)}")
            section["artifacts"]["common"][key] = {"filename": fname, "sha256": sums[fname]}

    return lock


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=repo_root / "artifacts.lock.json")
    parser.add_argument("--component", choices=("core", "bridge", "hyperhdr"), required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--sums-file", type=Path, default=None)
    args = parser.parse_args(argv)

    lock = json.loads(args.lock.read_text(encoding="utf-8"))
    repo = lock[args.component]["repo"]
    sums_text = args.sums_file.read_text(encoding="utf-8") if args.sums_file else _fetch_sums(repo, args.tag)
    sums = _parse_sums(sums_text)

    updated = update_lock_data(lock, args.component, args.tag, sums)
    args.lock.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
    print(f"Updated {args.lock} -> {args.component} {args.tag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
