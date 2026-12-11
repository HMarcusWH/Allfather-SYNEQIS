"""Verify the complete installed tree against its pinned distribution manifest."""

import hashlib
import json
import os
from pathlib import Path
import stat


INVENTORY = "install-manifest.json"
RECEIPT_NAME = "product-build-receipt.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_inventory(root):
    require(stat.S_ISDIR(root.lstat().st_mode), "Install root is not a real directory")
    directories = set()
    files = set()
    pending = [root]
    while pending:
        for path in pending.pop().iterdir():
            mode = path.lstat().st_mode
            name = path.relative_to(root).as_posix()
            if stat.S_ISDIR(mode):
                directories.add(name)
                pending.append(path)
            else:
                require(stat.S_ISREG(mode), f"Nonregular install member: {name}")
                files.add(name)
    return files, directories


def check_tree(install, manifest):
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    expected = {**manifest["files"], INVENTORY: {"sha256": sha256(manifest_bytes), "mode": "0644"}}
    actual, directories = file_inventory(install)
    if RECEIPT_NAME in actual:
        expected[RECEIPT_NAME] = {"sha256": manifest["receipt_sha256"], "mode": "0644"}
    missing, extra = expected.keys() - actual, actual - expected.keys()
    require(not missing and not extra,
            f"Install inventory differs (missing: {sorted(missing)}, extra: {sorted(extra)})")
    expected_directories = {parent.as_posix() for name in expected for parent in Path(name).parents
                            if parent != Path(".")}
    require(directories == expected_directories, "Unexpected install directory")
    for name, pin in sorted(expected.items()):
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(install / name, flags), "rb") as stream:
            details = os.fstat(stream.fileno())
            require(stat.S_ISREG(details.st_mode) and details.st_nlink == 1,
                    f"Aliased or nonregular install file: {name}")
            require(stat.S_IMODE(details.st_mode) == int(pin["mode"], 8),
                    f"Install file mode differs: {name}")
            require(hashlib.file_digest(stream, "sha256").hexdigest() == pin["sha256"],
                    f"Install file SHA-256 differs: {name}")
    return len(expected)
