#!/bin/sh
# Portable ARI installer bootstrap.  The transaction engine is stdlib Python.
set -eu

SCRIPT_PATH=
case "$0" in
    */*)
        SCRIPT_PATH=$0
        ;;
    install.sh)
        if [ -f "$0" ]; then
            SCRIPT_PATH=$0
        fi
        ;;
esac
SCRIPT_DIR=
if [ -n "$SCRIPT_PATH" ]; then
    SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")" 2>/dev/null && pwd -P || true)
fi
HELPER=
if [ -n "$SCRIPT_DIR" ]; then
    HELPER="$SCRIPT_DIR/scripts/ari_update_check.py"
fi

if command -v python3 >/dev/null 2>&1; then
    PYTHON=python3
else
    echo "ARI_INSTALL ERROR: python3 is required" >&2
    exit 2
fi

# All bundled Python modules are tested on 3.9+ and use syntax/features from
# that baseline. Gate before parsing either the local helper or the inline
# bootstrap so older interpreters fail with a deliberate diagnostic rather
# than an opaque SyntaxError.
if ! "$PYTHON" -I -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
    echo "ARI_INSTALL ERROR: Python 3.9 or newer is required" >&2
    exit 2
fi

# A checked-out or installed payload has the helper beside this file. A local
# checkout defaults to its own manifest-valid bytes; the global source default
# remains the canonical GitHub repository for curl-piped/bootstrap use.
if [ -n "$SCRIPT_DIR" ] && [ -f "$HELPER" ]; then
    if [ ! -f "$SCRIPT_DIR/.ari-install.json" ] && [ -f "$SCRIPT_DIR/payload.manifest.json" ] && [ -z "${ARI_SOURCE+x}" ]; then
        case "${1:-install}" in
            install)
                ARI_SOURCE=$SCRIPT_DIR
                export ARI_SOURCE
                ;;
        esac
    fi
    if [ "$#" -eq 0 ]; then
        if [ -f "$SCRIPT_DIR/.ari-install.json" ]; then
            set -- status
        else
            set -- install
        fi
    fi
    exec "$PYTHON" -I "$HELPER" "$@"
fi

# curl-piped bootstrap: resolve the mutable ref, fetch from the immutable
# commit URL, and verify the helper against that commit's manifest before it is
# executed.  The downloaded helper then verifies every payload byte again.
"$PYTHON" -I - "$@" <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

SOURCE = os.environ.get("ARI_SOURCE") or "https://github.com/sirouk/ari-skill.git"
REF = os.environ.get("ARI_REF") or "main"
COMMIT = os.environ.get("ARI_COMMIT", "")
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
REPO_RE = re.compile(r"^(?:https://github\.com/|git@github\.com:)([^/]+/[^/]+?)(?:\.git)?$")

def fail(message: str) -> "NoReturn":
    print(f"ARI_INSTALL ERROR: {message}", file=sys.stderr)
    raise SystemExit(2)

def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "ari-installer/1"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read()
    except Exception as exc:
        fail(f"download failed for {url}: {exc}")

def ls_remote_commit(output: str, ref: str) -> str:
    records = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and SHA_RE.fullmatch(fields[0]):
            records[fields[1]] = fields[0].lower()
    peeled_name = f"{ref}^{{}}" if ref.startswith("refs/") else f"refs/tags/{ref}^{{}}"
    if peeled_name in records:
        return records[peeled_name]
    peeled = {sha for name, sha in records.items() if name.endswith("^{}")}
    if len(peeled) == 1:
        return peeled.pop()
    preferred = [ref] if ref.startswith("refs/") else [f"refs/heads/{ref}", f"refs/tags/{ref}", ref]
    for name in preferred:
        if name in records:
            return records[name]
    candidates = set(records.values())
    return candidates.pop() if len(candidates) == 1 else ""

match = REPO_RE.match(SOURCE)
if not match:
    fail("curl-piped installation supports GitHub sources; use a local checkout with --source PATH otherwise")
repo = match.group(1)

if COMMIT:
    if not SHA_RE.fullmatch(COMMIT):
        fail("ARI_COMMIT must be a full 40-hex commit")
    commit = COMMIT.lower()
elif SHA_RE.fullmatch(REF):
    commit = REF.lower()
else:
    commit = ""
    try:
        result = subprocess.run(
            ["git", "ls-remote", SOURCE, REF, f"{REF}^{{}}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        commit = ls_remote_commit(result.stdout, REF)
    except (OSError, subprocess.SubprocessError):
        pass
    if not commit:
        api = f"https://api.github.com/repos/{repo}/commits/{urllib.parse.quote(REF, safe='')}"
        try:
            candidate = json.loads(download(api).decode("utf-8"))["sha"]
        except (KeyError, TypeError, ValueError, UnicodeError) as exc:
            fail(f"could not resolve ref {REF!r} to a commit: {exc}")
        if not isinstance(candidate, str) or not SHA_RE.fullmatch(candidate):
            fail(f"ref {REF!r} did not resolve to a full commit")
        commit = candidate.lower()

raw = f"https://raw.githubusercontent.com/{repo}/{commit}"
temporary = Path(tempfile.mkdtemp(prefix="ari-bootstrap-"))
os.chmod(temporary, 0o700)
try:
    manifest_bytes = download(f"{raw}/payload.manifest.json")
    helper_bytes = download(f"{raw}/scripts/ari_update_check.py")
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        expected = manifest["files"]["scripts/ari_update_check.py"]
    except (KeyError, TypeError, ValueError, UnicodeError) as exc:
        fail(f"malformed payload manifest: {exc}")
    if manifest.get("schema") != "ari.payload-manifest.v1" or manifest.get("algorithm") != "sha256":
        fail("unsupported payload manifest")
    if not isinstance(expected, str) or hashlib.sha256(helper_bytes).hexdigest() != expected:
        fail("bootstrap helper digest mismatch")
    helper = temporary / "ari_update_check.py"
    helper.write_bytes(helper_bytes)
    os.chmod(helper, 0o700)
    argv = sys.argv[1:] or ["install"]
    env = os.environ.copy()
    env.update({"ARI_SOURCE": SOURCE, "ARI_REF": REF, "ARI_COMMIT": commit})
    result = subprocess.run([sys.executable, "-I", str(helper), *argv], env=env)
    raise SystemExit(result.returncode)
finally:
    shutil.rmtree(temporary, ignore_errors=True)
PY
