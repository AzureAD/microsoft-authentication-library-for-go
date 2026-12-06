# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.
"""Build a local-only Windows or Linux x64 validation bundle, never a release artifact."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

SDK = "github.com/AzureAD/microsoft-authentication-library-for-go"
NATIVE_DIR = "native/"
PINS = {
    "90ea7631331d23a43e0abc7f7af89b44bda67cfa183a70a8b76d988d9d3036b8":
        ("windows/amd64", "symcrypt-windows-amd64-release-103.13.0-286762b7.zip", "dll/symcrypt.dll",
         "55532eb177f309cc68e23e44b58b68f86e0b06cd72405cdb497b53bba09a222a"),
    "c3aa92e01a3c15e33b54ca3d5e49b62076a72d4e84b3b80e2f8f4d6877427269":
        ("linux/amd64", "symcrypt-linux-generic-amd64-release-103.13.0-286762b.tar.gz", "lib/libsymcrypt.so.103.13.0",
         "3e5f7d6ad1d7740fbce03ba884b6a3b51fc0a815f69715bf946c162619d7b849"),
}
COMMON = ("inc/symcrypt.h", "inc/symcrypt_internal.h",
          "inc/symcrypt_internal_shared.inc", "inc/symcrypt_low_level.h", "LICENSE.txt", "NOTICE.txt")


def native_payload(native):
    with native.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        if digest not in PINS:
            raise ValueError("unrecognized upstream archive SHA-256")
        platform, archive_name, library, library_hash = PINS[digest]
        source.seek(0)
        if platform == "windows/amd64":
            with ZipFile(source) as archive:
                files = {NATIVE_DIR + n: archive.read(n) for n in (*COMMON, library)}
        else:
            # Only regular, explicitly named payloads; do not package the symlinks.
            with tarfile.open(fileobj=source, mode="r:gz") as archive:
                files = {NATIVE_DIR + n: archive.extractfile("./" + n).read()
                         for n in (*COMMON, library, "inc/symcrypt_no_sal.h")}
    if hashlib.sha256(files[NATIVE_DIR + library]).hexdigest() != library_hash:
        raise ValueError("wrong library SHA-256")
    return files, {"platform": platform, "library": NATIVE_DIR + library, "library_sha256": library_hash,
                   "upstream": f"https://github.com/microsoft/SymCrypt/releases/download/v103.13.0/{archive_name}",
                   "upstream_sha256": digest}


def build(revision, native):
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("specify the full reviewed Git SHA")
    files, provenance = native_payload(native)

    modules = []
    for path in (SDK, SDK + "/symcrypt"):
        mod = json.loads(subprocess.check_output(["go", "mod", "download", "-json", path + "@" + revision]))
        if mod["Path"] != path or mod["Origin"]["Hash"] != revision or not mod["Sum"].startswith("h1:"):
            raise ValueError("Go resolved a different module or revision")
        modules.append({key: mod[key] for key in ("Path", "Version", "Sum", "GoModSum")})
        # Go's file GOPROXY protocol escapes upper-case module-path letters.
        escaped = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), path)
        prefix = f"proxy/{escaped}/@v/{mod['Version']}"
        for field, suffix in (("Info", ".info"), ("GoMod", ".mod"), ("Zip", ".zip")):
            files[prefix + suffix] = Path(mod[field]).read_bytes()

    manifest = {
        "purpose": "validation-only; not approved for redistribution or production",
        **provenance, "revision": revision, "modules": modules,
        "sha256": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    # Do not overwrite or append to an existing bundle. Fixed timestamps keep
    # the archive independent of the local staging directory and wall clock.
    blob = io.BytesIO()
    with ZipFile(blob, "w") as archive:
        for name, data in sorted(files.items()):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=ZIP_DEFLATED)
    with open("validation-only.zip", "xb") as dest:
        dest.write(blob.getbuffer())
    print(hashlib.sha256(blob.getbuffer()).hexdigest(), "validation-only.zip")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("native_archive", type=Path)
    args = parser.parse_args()
    build(args.revision, args.native_archive)
