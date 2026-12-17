#!/usr/bin/env python3
"""Repair the embedded ZIP archive whose central directory was damaged."""
from __future__ import annotations

import base64
import io
import struct
import zipfile
from pathlib import Path

SOURCE = Path("bundle.b64")
OUTPUT = Path("bundle.fixed.zip")
LOCAL = 0x04034B50
CENTRAL = 0x02014B50
EOCD = 0x06054B50

encoded = SOURCE.read_text(encoding="ascii").strip()
raw = bytearray(base64.b64decode(encoded, validate=True))

entries = []
offset = 0

# The local file records and compressed file data are intact. Rebuild the
# central directory from those records instead of trusting the damaged index.
while offset + 30 <= len(raw) and struct.unpack_from("<I", raw, offset)[0] == LOCAL:
    (
        _signature,
        version_needed,
        flags,
        method,
        mod_time,
        mod_date,
        crc32,
        compressed_size,
        uncompressed_size,
        name_length,
        extra_length,
    ) = struct.unpack_from("<IHHHHHIIIHH", raw, offset)

    if flags & 0x08:
        raise RuntimeError("ZIP data-descriptor entries are not supported by this repair.")
    if method not in (0, 8):
        raise RuntimeError(f"Unsupported ZIP compression method: {method}")

    name_start = offset + 30
    extra_start = name_start + name_length
    data_start = extra_start + extra_length
    data_end = data_start + compressed_size
    if data_end > len(raw):
        raise RuntimeError("Truncated ZIP entry data.")

    name = bytes(raw[name_start:extra_start])
    # Correct the single filename typo in the embedded archive. The
    # replacement has the same byte length, so the local record stays aligned.
    if name.endswith(b"requirents.txtUP"):
        corrected = name[:-len(b"requirents.txtUP")] + b"requirements.txt"
        if len(corrected) != name_length:
            raise RuntimeError("Corrected filename length does not match the ZIP header.")
        raw[name_start:extra_start] = corrected
        name = corrected

    extra = bytes(raw[extra_start:data_start])
    entries.append({
        "offset": offset,
        "version_needed": version_needed,
        "flags": flags,
        "method": method,
        "mod_time": mod_time,
        "mod_date": mod_date,
        "crc32": crc32,
        "compressed_size": compressed_size,
        "uncompressed_size": uncompressed_size,
        "name": name,
        "extra": extra,
    })
    offset = data_end

if len(entries) != 10:
    raise RuntimeError(f"Expected 10 local ZIP entries, found {len(entries)}.")

central_offset = offset
central_records = []
for item in entries:
    name = item["name"]
    # Central-directory extra fields are unnecessary here; local extra fields
    # remain intact in the archive and the filenames are plain ASCII.
    central_records.append(struct.pack(
        "<IHHHHHHIIIHHHHHII",
        CENTRAL,
        20,  # version made by
        item["version_needed"],
        item["flags"],
        item["method"],
        item["mod_time"],
        item["mod_date"],
        item["crc32"],
        item["compressed_size"],
        item["uncompressed_size"],
        len(name),
        0,  # extra length
        0,  # comment length
        0,  # disk number start
        0,  # internal file attributes
        0,  # external file attributes
        item["offset"],
    ) + name)

central_directory = b"".join(central_records)
if len(entries) > 0xFFFF:
    raise RuntimeError("ZIP64 archives are not supported by this repair.")

end_record = struct.pack(
    "<IHHHHIIH",
    EOCD,
    0, 0,
    len(entries), len(entries),
    len(central_directory),
    central_offset,
    0,  # archive comment length
)

fixed = bytes(raw[:central_offset]) + central_directory + end_record
extract_root = Path("/tmp/ytbundle")
if extract_root.exists():
    import shutil
    shutil.rmtree(extract_root)

with zipfile.ZipFile(io.BytesIO(fixed), "r") as archive:
    names = archive.namelist()
    required_path = "youtube-agent-mcp/requirements.txt"
    if required_path not in names:
        raise RuntimeError("requirements.txt is missing from the embedded archive.")

    for info in archive.infolist():
        if info.is_dir():
            (extract_root / info.filename).mkdir(parents=True, exist_ok=True)
            continue
        if info.filename == required_path:
            print("Skipping damaged archived requirements.txt; root requirements.txt will be used.", flush=True)
            continue
        print(f"Extracting verified entry: {info.filename}", flush=True)
        data = archive.read(info)
        target = extract_root / info.filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    # Report imports from the recovered runtime files so dependency gaps are visible.
    import ast
    for source_name in ("app.py", "bootstrap_upstream.py"):
        source_path = extract_root / "youtube-agent-mcp" / source_name
        if source_path.exists():
            tree = ast.parse(source_path.read_text(encoding="utf-8"))
            modules = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    modules.add(node.module.split(".")[0])
            print(f"{source_name} imports: {', '.join(sorted(modules))}", flush=True)

    print(f"Recovered {len(names) - 1} archive entries; excluded one damaged requirements file.", flush=True)

OUTPUT.write_bytes(fixed)
