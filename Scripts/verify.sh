#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Luiz Widmer
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail

NOCTBOARD_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$NOCTBOARD_ROOT"

NOCTBOARD_SWIFT_FLAGS=(--disable-automatic-resolution)
# --offline requires existing lockfile/checkouts instead of re-resolving them.
if (( $# > 1 )) || [[ $# == 1 && "${1:-}" != "--offline" ]]; then
  echo "Usage: Scripts/verify.sh [--offline]" >&2
  exit 2
fi

# Keep the reviewed public revision independent of the manifest and lockfile.
NOCTBOARD_EXPECTED_NOCTWEAVE_REVISION="29a2164d2380e8ed4cc54d50009470f364b966f4"
NOCTBOARD_EXPECTED_NOCTWEAVE_URL="https://github.com/luizwidmer/Noctweave.git"
if [[ ! "${NOCTBOARD_EXPECTED_NOCTWEAVE_REVISION}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "The reviewed Noctweave pin must be a full Git commit revision." >&2
  exit 2
fi

NOCTBOARD_MANIFEST_JSON="$(env -u NOCTWEAVE_PACKAGE_PATH swift package dump-package)"
python3 - "$NOCTBOARD_EXPECTED_NOCTWEAVE_REVISION" "$NOCTBOARD_EXPECTED_NOCTWEAVE_URL" "$NOCTBOARD_MANIFEST_JSON" <<'PY'
import json
import sys
from pathlib import Path

revision, url, manifest_json = sys.argv[1:]
manifest = json.loads(manifest_json)
dependencies = [
    item for dependency in manifest["dependencies"]
    for item in dependency.get("sourceControl", []) if item.get("identity") == "noctweave"
]
if (len(dependencies) != 1 or dependencies[0].get("requirement") != {"revision": [revision]}
        or dependencies[0].get("location") != {"remote": [{"urlString": url}]}):
    print("Package.swift must require the reviewed public Noctweave revision.", file=sys.stderr)
    raise SystemExit(2)

resolved = json.loads(Path("Package.resolved").read_text(encoding="utf-8"))
pins = [pin for pin in resolved["pins"] if pin.get("identity") == "noctweave"]
if (len(pins) != 1 or pins[0].get("kind") != "remoteSourceControl"
        or pins[0].get("location") != url or pins[0].get("state") != {"revision": revision}):
    print("Package.resolved must lock the reviewed public Noctweave revision.", file=sys.stderr)
    raise SystemExit(2)
PY

verify_remote_noctweave_checkout() {
  local checkout=".build/checkouts/Noctweave"
  local revision status
  if ! revision="$(git -C "$checkout" rev-parse --verify HEAD 2>/dev/null)" || \
    [[ "$revision" != "$NOCTBOARD_EXPECTED_NOCTWEAVE_REVISION" ]] || \
    ! status="$(git -C "$checkout" status --porcelain --untracked-files=normal -- .)" || \
    [[ -n "$status" ]]; then
    echo "The SwiftPM checkout must be the clean reviewed Noctweave revision." >&2
    exit 2
  fi
}

if [[ -n "${NOCTWEAVE_PACKAGE_PATH:-}" && ! -f "${NOCTWEAVE_PACKAGE_PATH}/Package.swift" ]]; then
  echo "NOCTWEAVE_PACKAGE_PATH does not contain Package.swift: ${NOCTWEAVE_PACKAGE_PATH}" >&2
  exit 2
fi

if [[ -n "${NOCTWEAVE_PACKAGE_PATH:-}" ]]; then
  NOCTBOARD_LOCAL_NOCTWEAVE_REVISION="$(git -C "${NOCTWEAVE_PACKAGE_PATH}" rev-parse HEAD 2>/dev/null || true)"
  if [[ "${NOCTBOARD_LOCAL_NOCTWEAVE_REVISION}" != "${NOCTBOARD_EXPECTED_NOCTWEAVE_REVISION}" && "${NOCTBOARD_ALLOW_UNPINNED_NOCTWEAVE:-0}" != "1" ]]; then
    echo "Local Noctweave revision must equal ${NOCTBOARD_EXPECTED_NOCTWEAVE_REVISION}." >&2
    echo "Set NOCTBOARD_ALLOW_UNPINNED_NOCTWEAVE=1 only for deliberate dependency development." >&2
    exit 2
  fi
  if [[ -n "$(git -C "${NOCTWEAVE_PACKAGE_PATH}" status --porcelain --untracked-files=no -- . 2>/dev/null)" && "${NOCTBOARD_ALLOW_UNPINNED_NOCTWEAVE:-0}" != "1" ]]; then
    echo "Local Noctweave checkout has tracked changes; publication verification requires the clean public pin." >&2
    exit 2
  fi
else
  NOCTBOARD_LOCK_CHECKSUM="$(shasum -a 256 Package.resolved)"
  if [[ $# == 0 ]]; then
    swift package resolve
  fi
  if [[ "$(shasum -a 256 Package.resolved)" != "$NOCTBOARD_LOCK_CHECKSUM" ]]; then
    echo "Dependency resolution changed Package.resolved." >&2
    exit 2
  fi
  verify_remote_noctweave_checkout
fi

echo "Building NoctBoard and running debug unit tests"
swift build "${NOCTBOARD_SWIFT_FLAGS[@]}"
NOCTBOARD_RUN_RELAY_INTEGRATION=0 swift test "${NOCTBOARD_SWIFT_FLAGS[@]}"

# Keep Core's debug-only test fixtures enabled. Optimize the loopback pass
# because it repeatedly validates and serializes complete group histories.
echo "Running optimized debug tests with the local relay enabled"
NSUnbufferedIO=YES NOCTBOARD_RUN_RELAY_INTEGRATION=1 \
  swift test "${NOCTBOARD_SWIFT_FLAGS[@]}" -Xswiftc -O

echo "Running release unit tests"
NOCTBOARD_RUN_RELAY_INTEGRATION=0 swift test "${NOCTBOARD_SWIFT_FLAGS[@]}" -c release
echo "Running the release demo"
swift run "${NOCTBOARD_SWIFT_FLAGS[@]}" -c release NoctBoardDemo
git diff --check
