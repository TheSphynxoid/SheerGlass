#!/bin/sh
# Builds and signs a release into dist/ (see docs/releasing.md). It does not
# publish: the release workflow does that.
#   sh scripts/release.sh build vX.Y.Z   everything but signing: the binaries,
#       release.json and an unsigned SHA256SUMS in dist/, and release-notes.md
#       (not in dist/). Refuses to run with RELEASE_SIGNING_KEY set, so the
#       key never sits in the build's environment. Used by the workflow.
#   RELEASE_SIGNING_KEY=<base64 private key> sh scripts/release.sh vX.Y.Z
#       the same, then signs SHA256SUMS: for a local release.
# Needs a clean checkout of exactly that tag.
set -eu

fail() { echo "release.sh: $*" >&2; exit 1; }

mode=sign
if [ "${1:-}" = build ]; then
	mode=build
	shift
fi
tag=${1:-}
if ! printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
	echo "usage: sh scripts/release.sh [build] vMAJOR.MINOR.PATCH" >&2
	exit 2
fi

if [ "$mode" = build ]; then
	[ -z "${RELEASE_SIGNING_KEY:-}" ] || fail "RELEASE_SIGNING_KEY is set; the build must not see the signing key"
else
	[ -n "${RELEASE_SIGNING_KEY:-}" ] || fail "RELEASE_SIGNING_KEY is not set"
fi
[ -f release/security.json ] || fail "release/security.json, the security notice, is missing"
for f in release/signing-keys.pub release/signing-keys.pub.sig; do
	[ -f "$f" ] || fail "$f is missing; the signing-key bundle must be committed (docs/releasing.md, rotating the signing key)"
done
[ -z "$(git status --porcelain)" ] || fail "the working tree is not clean"
got=$(sh scripts/version.sh)
[ "$got" = "$tag" ] || fail "the checkout is at $got, not exactly $tag"

sign="go run ./tools/releasesign"
$sign patch-rule --tag "$tag"
$sign branch-rule --tag "$tag"
$sign notice-rule --tag "$tag"

sh build.sh

# build.sh regenerates tracked files (templ, app.css); a difference would have
# stamped a .dirty version into the binaries.
changed=$(git status --porcelain)
[ -z "$changed" ] || fail "generated files differ from the commit: $changed"
got=$(sh scripts/version.sh)
[ "$got" = "$tag" ] || fail "after the build the version is $got, not $tag"

rm -rf dist
mkdir dist
for arch in amd64 arm64; do
	cp "bin/linux-$arch/sheerglassd" "dist/sheerglassd-linux-$arch"
	cp "bin/linux-$arch/sheerglass-agent" "dist/sheerglass-agent-linux-$arch"
	cp "bin/linux-$arch/sheerglass" "dist/sheerglass-linux-$arch"
	cp "bin/darwin-$arch/sheerglass" "dist/sheerglass-darwin-$arch"
done
cp bin/windows-amd64/sheerglass.exe dist/sheerglass-windows-amd64.exe
cp release/signing-keys.pub release/signing-keys.pub.sig dist/
# Every release carries the list of security fixes; SHA256SUMS covers it.
cp release/security.json dist/security-notice.json

# The schema is the highest migration number.
schema=$(ls internal/store/migrations | sed -n 's/^\([0-9][0-9]*\)_.*\.sql$/\1/p' | sort -n | tail -n 1 | sed 's/^0*//')
[ -n "$schema" ] || fail "no migrations found"
commit=$(git rev-parse HEAD)

$sign dist --version "$tag" --commit "$commit" --schema "$schema" --dir dist
[ "$mode" = build ] || $sign sign --key-env RELEASE_SIGNING_KEY dist/SHA256SUMS

# Release notes: the tag's row of the table in docs/releasing.md, then the
# security notice's entries for this tag. The tag is matched as a fixed
# string at the start of a table row.
notes=$(grep -F "| $tag " docs/releasing.md | awk -v p="| $tag " 'index($0, p) == 1 { print; exit }' | sed 's/^[^|]*|[^|]*| *//; s/ *|$//')
[ -n "$notes" ] || notes="Release $tag"
security=$($sign notice-notes --tag "$tag")
printf '%s\n' "$notes" >release-notes.md
[ -z "$security" ] || printf '\n%s\n' "$security" >>release-notes.md

echo "release.sh: $tag staged in dist/ ($mode)"
