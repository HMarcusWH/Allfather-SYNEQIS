#!/usr/bin/env python3
"""Install the packet 03 JSON Schema files from the locked local build input."""

import argparse
import ctypes
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from zipfile import BadZipFile, ZipFile


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_PREFIX = "baseline-v2.1/refinement/schemas/v1/"
SHARED = "shared.schema.json"
# Read at most one byte beyond the size of the publicly pinned v2.2 input.
ARCHIVE_SIZE = 4_258_861


def release_inputs(catalogue=None):
    if catalogue is None:
        catalogue = json.loads((ROOT / "build/packet-index.json").read_bytes())
    packet, = (row for row in catalogue["packets"] if row["id"] == "03-wire-records")
    names = sorted(Path(path).name for path in packet["protected_paths"]
                   if Path(path).parent.as_posix() == "schemas/v1" and path.endswith(".schema.json"))
    if len(names) != 15 or len(set(names)) != len(names) or SHARED not in names:
        raise ValueError("The packet 03 inventory must name 14 schema roots and one shared schema")
    return catalogue["v2_2_archive_sha256"], names


def read_schemas(source, expected_hash, names):
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("The schema source must be a regular archive file")
        data = stream.read(ARCHIVE_SIZE + 1)
    if len(data) > ARCHIVE_SIZE or hashlib.sha256(data).hexdigest() != expected_hash:
        raise ValueError("Source archive SHA-256 differs from the release pin")

    # ZIP parsing uses the same immutable bytes that passed the pin check.
    with ZipFile(io.BytesIO(data)) as archive:
        selected = {}
        for entry in archive.infolist():
            if not entry.filename.startswith(ARCHIVE_PREFIX):
                continue
            name = entry.filename[len(ARCHIVE_PREFIX):]
            if name in names:
                if name in selected:
                    raise ValueError(f"Duplicate schema archive member: {name}")
                selected[name] = archive.read(entry)
        absent = sorted(set(names) - selected.keys())
        if absent:
            raise ValueError("Missing schema archive members: " + ", ".join(absent))
        return selected


def references(value):
    if isinstance(value, dict):
        if "$ref" in value:
            yield value["$ref"]
        for child in value.values():
            yield from references(child)
    elif isinstance(value, list):
        for child in value:
            yield from references(child)


def verify_references(files):
    documents = {name: json.loads(raw) for name, raw in files.items()}
    count = 0
    for name, document in documents.items():
        identity = document.get("$id") if isinstance(document, dict) else None
        if not isinstance(identity, str) or identity.rsplit("/", 1)[-1] != name:
            raise ValueError(f"Schema identity disagrees with its filename: {name}")
        for ref in references(document):
            if not isinstance(ref, str):
                raise ValueError(f"Non-string schema reference in {name}")
            target_name, _, fragment = ref.partition("#")
            target_name = target_name or name
            if target_name not in documents or (fragment and not fragment.startswith("/")):
                raise ValueError(f"Unresolved schema reference in {name}: {ref}")
            target = documents[target_name]
            for part in fragment.split("/")[1:]:
                key = part.replace("~1", "/").replace("~0", "~")
                if isinstance(target, dict) and key in target:
                    target = target[key]
                elif isinstance(target, list) and key.isascii() and key.isdigit():
                    index = int(key)
                    if str(index) != key or index >= len(target):
                        raise ValueError(f"Invalid array index in {name}: {ref}")
                    target = target[index]
                else:
                    raise ValueError(f"Unresolved JSON Pointer in {name}: {ref}")
            if not isinstance(target, (dict, bool)):
                raise ValueError(f"Reference does not identify a schema in {name}: {ref}")
            count += 1
    return count


def publish_directory(stage, destination):
    # Linux renameat2 with RENAME_NOREPLACE protects even a competing empty directory.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise OSError(errno.ENOSYS, "Atomic schema installation requires Linux renameat2")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(stage), -100, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def install(source, destination, expected_hash, names):
    files = read_schemas(source, expected_hash, names)
    resolved = verify_references(files)
    hashes = {name: hashlib.sha256(files[name]).hexdigest() for name in sorted(files)}
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        stage = Path(temporary) / "schemas"
        stage.mkdir()
        for name in sorted(files):
            (stage / name).write_bytes(files[name])
        publish_directory(stage, destination)
    return {"archive_sha256": expected_hash, "files": hashes, "resolved_refs": resolved}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True, help="pinned local v2.2 build archive")
    parser.add_argument("--output", type=Path, required=True, help="fresh schema directory under an existing parent")
    args = parser.parse_args()
    try:
        receipt = install(args.archive, args.output, *release_inputs())
    except (OSError, ValueError, BadZipFile) as error:
        sys.exit(str(error))
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
