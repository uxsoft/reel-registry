#!/usr/bin/env bash
# Validates every pkgs/<owner>/<repo>/reel.toml:
#   1. against schema/reel.schema.json (paths confined, no URLs, only known variables);
#      the samples in schema/tests/ check the schema itself;
#      Also every vendor.toml, against schema/vendor.schema.json;
#   2. every registry_file exists next to the sidecar and is a regular file, not a link.
# Needs check-jsonschema on PATH (CI: pipx run check-jsonschema==<pinned>), or set
# CHECK_JSONSCHEMA to the command to run.
set -euo pipefail
cd "$(dirname "$0")/.."

mapfile -t sidecars < <(find pkgs -name reel.toml -type f | sort)
if [ "${#sidecars[@]}" -eq 0 ]; then
  echo "no reel.toml found" >&2
  exit 1
fi

check() { ${CHECK_JSONSCHEMA:-check-jsonschema} --schemafile schema/reel.schema.json "$@"; }

mapfile -t vendors < <(find pkgs -name vendor.toml -type f | sort)
${CHECK_JSONSCHEMA:-check-jsonschema} --schemafile schema/vendor.schema.json schema/tests/vendor*.toml ${vendors[@]+"${vendors[@]}"}

check "${sidecars[@]}" schema/tests/valid/*.toml

# The schema must keep rejecting each known-bad sidecar.
for bad in schema/tests/invalid/*.toml; do
  if check "$bad" >/dev/null 2>&1; then
    echo "schema accepted $bad, which must be rejected" >&2
    exit 1
  fi
done
for bad in schema/tests/invalid-vendor/*.toml; do
  if ${CHECK_JSONSCHEMA:-check-jsonschema} --schemafile schema/vendor.schema.json "$bad" >/dev/null 2>&1; then
    echo "schema accepted $bad, which must be rejected" >&2
    exit 1
  fi
done

python3 -I - "${sidecars[@]}" <<'PY'
import os, sys, tomllib

failed = False
for path in sys.argv[1:]:
    folder = os.path.dirname(path)
    with open(path, "rb") as f:
        doc = tomllib.load(f)
    linux = doc.get("linux", {})
    refs = []
    if "registry_file" in linux.get("desktop", {}):
        refs.append(linux["desktop"]["registry_file"])
    refs += [i["registry_file"] for i in linux.get("icons", []) if "registry_file" in i]
    for ref in refs:
        target = os.path.join(folder, ref)
        real_folder = os.path.realpath(folder)
        if os.path.islink(target) or not os.path.isfile(target):
            print(f"{path}: registry_file {ref!r} is missing or not a regular file", file=sys.stderr)
            failed = True
        elif not os.path.realpath(target).startswith(real_folder + os.sep):
            print(f"{path}: registry_file {ref!r} leaves the sidecar's folder", file=sys.stderr)
            failed = True
sys.exit(1 if failed else 0)
PY
echo "reel.toml: ${#sidecars[@]} sidecar(s) OK"
