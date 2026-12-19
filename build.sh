#!/usr/bin/env bash
#
#
#
set -euo pipefail

cd "$(dirname "$0")"

POM="pom.xml"
PLUGIN_YML="src/main/resources/plugin.yml"
PLUGIN_DIR="src/main/resources"
RELEASES_DIR="${RELEASES_DIR:-/home/server/minesecure-endpoint/releases}"
BRANCH="${BUILD_BRANCH:-stable}"

BUMP_TYPE="patch"
SET_VERSION=""
SET_SHA256=""
while [ $# -gt 0 ]; do
    case "$1" in
        --major) BUMP_TYPE="major" ;;
        --minor) BUMP_TYPE="minor" ;;
        --patch) BUMP_TYPE="patch" ;;
        --branch=*) BRANCH="${1#--branch=}" ;;
        --branch) shift; BRANCH="${1:-stable}" ;;
        --set=*) SET_VERSION="${1#--set=}" ;;
        --set) shift; SET_VERSION="${1:-}" ;;
        --sha256=*) SET_SHA256="${1#--sha256=}" ;;
        --sha256) shift; SET_SHA256="${1:-}" ;;
        *) echo "Unknown arg: $1" >&2; exit 1 ;;
    esac
    shift
done

CURRENT_VERSION=$(grep -E '^version:' "$PLUGIN_YML" | sed -E 's/^version:[[:space:]]*//' | tr -d '"' | tr -d ' ')
echo "Current version: $CURRENT_VERSION"

BASE_VERSION=$(echo "$CURRENT_VERSION" | sed -E 's/-[a-zA-Z]+$//')
SUFFIX=$(echo "$CURRENT_VERSION" | sed -E 's/^[0-9]+\.[0-9]+\.[0-9]+//')

MAJOR=$(echo "$BASE_VERSION" | cut -d. -f1)
MINOR=$(echo "$BASE_VERSION" | cut -d. -f2)
PATCH=$(echo "$BASE_VERSION" | cut -d. -f3)

if [ -n "$SET_VERSION" ]; then
    NEW_VERSION="$SET_VERSION"
else
    case "$BUMP_TYPE" in
        major) MAJOR=$((MAJOR + 1)); MINOR=0; PATCH=0 ;;
        minor) MINOR=$((MINOR + 1)); PATCH=0 ;;
        patch) PATCH=$((PATCH + 1)) ;;
    esac
    NEW_VERSION="${MAJOR}.${MINOR}.${PATCH}${SUFFIX}"
fi

echo "New version: $NEW_VERSION (branch: $BRANCH)"

sed -i -E "s/^version:[[:space:]]*.*/version: \"$NEW_VERSION\"/" "$PLUGIN_YML"

python3 - "$POM" "$NEW_VERSION" <<'PYEOF'
import sys
pom_path, new_version = sys.argv[1], sys.argv[2]
with open(pom_path, "r") as f:
    content = f.read()

import re
pattern = r'(<artifactId>MineSecure</artifactId>\s*\n\s*)<version>[^<]*</version>(\s*\n\s*<packaging>)'
replacement = r'\1<version>' + new_version + '</version>\2'
new_content, count = re.subn(pattern, replacement, content)

if count == 0:
    print(f"WARNING: Could not find project version pattern in {pom_path}", file=sys.stderr)
else:
    with open(pom_path, "w") as f:
        f.write(new_content)
    print(f"Updated pom.xml project version to {new_version}")
PYEOF

echo "Updated plugin.yml and pom.xml to $NEW_VERSION"

echo "Compiling with Maven..."
if ! mvn -q clean package; then
    echo "Maven build failed!" >&2
    exit 1
fi

BUILT_JAR=$(ls target/*.jar 2>/dev/null | head -1)
if [ -z "$BUILT_JAR" ]; then
    echo "No JAR found in target/ after build!" >&2
    exit 1
fi

JAR_FILENAME="MineSecure-${NEW_VERSION}-secure.jar"
RELEASE_PATH="$RELEASES_DIR/$JAR_FILENAME"

mkdir -p "$RELEASES_DIR"
cp "$BUILT_JAR" "$RELEASE_PATH"
echo "Staged JAR: $RELEASE_PATH"

MANIFEST="$RELEASES_DIR/manifest.json"
if [ ! -f "$MANIFEST" ]; then
    echo '{"stable":{"latest":"2.0.1","releases":{}},"dev":{"latest":"2.0.1","releases":{}}}' > "$MANIFEST"
fi

python3 - "$MANIFEST" "$BRANCH" "$NEW_VERSION" "$JAR_FILENAME" "$RELEASE_PATH" <<'PYEOF'
import json, sys, os, hashlib

manifest_path, branch, version, filename, release_path = sys.argv[1:6]

# Compute sha256 of the built jar
sha256 = ""
if os.path.exists(release_path):
    h = hashlib.sha256()
    with open(release_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    sha256 = h.hexdigest()

with open(manifest_path, "r") as f:
    manifest = json.load(f)

if branch not in manifest:
    manifest[branch] = {"latest": version, "releases": {}}

releases = manifest[branch].setdefault("releases", {})
releases[version] = {
    "url": f"/v1/plugin/download?version={version}&branch={branch}",
    "filename": filename,
    "sha256": sha256
}

def parse_v(v):
    try:
        return tuple(int(x) for x in v.split(".")[:3])
    except Exception:
        return (0, 0, 0)

current_latest = manifest[branch].get("latest", "0.0.0")
if parse_v(version) >= parse_v(current_latest):
    manifest[branch]["latest"] = version

with open(manifest_path, "w") as f:
    json.dump(manifest, f, indent=2)

print(f"Manifest updated: {branch}/{version} -> {filename} (sha256={sha256})")
PYEOF

echo ""
echo "========================================"
echo "Build complete!"
echo "  Version:    $NEW_VERSION"
echo "  Branch:     $BRANCH"
echo "  JAR:        $RELEASE_PATH"
echo "  Manifest:   $MANIFEST"
echo "========================================"
echo ""
echo "Next steps:"
echo "  1. Commit and push to GitHub (Render auto-deploys the enforcer)"
echo "  2. Restart the MC server to load the new plugin version"
echo "  3. On next startup, the plugin will attest and auto-update if needed"
