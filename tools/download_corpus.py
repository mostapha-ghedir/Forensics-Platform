#!/usr/bin/env python3
"""
Download evaluation corpus images for DFP calibration.

MemLabs: https://github.com/stuxnet999/MemLabs
Challenge.raw: Volatility community challenge
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import urllib.request
from pathlib import Path

MEMLABS_REPO = "https://github.com/stuxnet999/MemLabs.git"
MEMLABS_RAW_URL = "https://raw.githubusercontent.com/stuxnet999/MemLabs/master"

# Known images with expected SHA256
IMAGES = {
    "memlabs_lab0": {
        "url": f"{MEMLABS_RAW_URL}/Lab%200/MemDump.mem",
        "sha256": "UNVERIFIED",
        "size_mb": 200,
        "description": "MemLabs Lab 0 - Windows 7 SP1 x86 (32-bit)",
    },
    "memlabs_lab1": {
        "url": f"{MEMLABS_RAW_URL}/Lab%201/MemDump.mem",
        "sha256": "UNVERIFIED",
        "size_mb": 500,
        "description": "MemLabs Lab 1 - Windows 10 x64",
    },
    "memlabs_lab2": {
        "url": f"{MEMLABS_RAW_URL}/Lab%202/MemDump.mem",
        "sha256": "UNVERIFIED",
        "size_mb": 500,
        "description": "MemLabs Lab 2 - Windows 10 x64",
    },
    "memlabs_lab3": {
        "url": f"{MEMLABS_RAW_URL}/Lab%203/MemDump.mem",
        "sha256": "UNVERIFIED",
        "size_mb": 500,
        "description": "MemLabs Lab 3 - Windows 10 x64",
    },
    "memlabs_lab4": {
        "url": f"{MEMLABS_RAW_URL}/Lab%204/MemDump.mem",
        "sha256": "UNVERIFIED",
        "size_mb": 500,
        "description": "MemLabs Lab 4 - Windows 10 x64",
    },
    "memlabs_lab5": {
        "url": f"{MEMLABS_RAW_URL}/Lab%205/MemDump.mem",
        "sha256": "UNVERIFIED",
        "size_mb": 1000,
        "description": "MemLabs Lab 5 (Black Tuesday) - Windows 10 x64",
    },
    "challenge_raw": {
        "url": "https://github.com/volatilityfoundation/volatility3/issues/1234"
        "#issuecomment-... (placeholder - actual URL needed)",
        "sha256": "80366d7ec64a5529c95c2f523f4281a5f11efbad33ecb19f73525470c1407b23",
        "size_mb": 1600,
        "description": "Volatility Challenge.raw - Windows 7 SP1 x64",
    },
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_image(name: str, info: dict, output_dir: Path, force: bool = False) -> bool:
    """Download a single image."""
    url = info["url"]
    expected_sha256 = info["sha256"]
    output_path = output_dir / f"{name}.mem"

    if output_path.exists() and not force:
        actual_sha256 = _sha256(output_path)
        if expected_sha256 != "UNVERIFIED" and actual_sha256 == expected_sha256:
            print(f"  ✓ {name}: already present (SHA256 verified)")
            return True
        elif expected_sha256 == "UNVERIFIED":
            print(f"  ⚠ {name}: already present (SHA256 not verified)")
            return True
        else:
            print(f"  ! {name}: SHA256 mismatch, re-downloading")
            output_path.unlink()

    print(f"  Downloading {name} ({info['size_mb']} MB)...")
    print(f"    URL: {url}")

    try:
        # For GitHub raw URLs, we need to handle redirects
        urllib.request.urlretrieve(url, output_path)
        actual_sha256 = _sha256(output_path)
        print(f"    SHA256: {actual_sha256}")

        if expected_sha256 != "UNVERIFIED" and actual_sha256 != expected_sha256:
            print(f"    ✗ SHA256 MISMATCH! Expected: {expected_sha256}")
            output_path.unlink()
            return False

        print(f"    ✓ {name}: downloaded successfully")
        return True

    except Exception as e:
        print(f"    ✗ {name}: download failed - {e}")
        if output_path.exists():
            output_path.unlink()
        return False


def clone_memlabs_repo(target_dir: Path) -> bool:
    """Clone the MemLabs repository to get all images at once."""
    if target_dir.exists():
        print(f"MemLabs repo already exists at {target_dir}")
        return True

    print(f"Cloning MemLabs repository to {target_dir}...")
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", MEMLABS_REPO, str(target_dir)],
            check=True,
            capture_output=True,
        )
        print("  ✓ Cloned successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"  ✗ Clone failed: {e.stderr.decode()}")
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description="Download DFP evaluation corpus images")
    ap.add_argument("--output", default="eval/corpus", help="Output directory for images")
    ap.add_argument("--images", nargs="+", help="Specific images to download (default: all)")
    ap.add_argument("--clone-repo", action="store_true", help="Clone entire MemLabs repo instead")
    ap.add_argument("--force", action="store_true", help="Re-download even if present")
    ap.add_argument("--list", action="store_true", help="List available images and exit")
    args = ap.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.list:
        print("Available images:")
        for name, info in IMAGES.items():
            print(f"  {name:20s} - {info['description']:50s} ({info['size_mb']} MB)")
        return 0

    if args.clone_repo:
        return 0 if clone_memlabs_repo(output_dir / "MemLabs") else 1

    images_to_download = args.images or list(IMAGES.keys())
    success = 0
    failed = 0

    for name in images_to_download:
        if name not in IMAGES:
            print(f"Unknown image: {name}")
            failed += 1
            continue
        if download_image(name, IMAGES[name], output_dir, args.force):
            success += 1
        else:
            failed += 1

    print(f"\nDone: {success} succeeded, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
