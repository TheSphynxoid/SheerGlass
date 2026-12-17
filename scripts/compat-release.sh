#!/bin/sh
# Proves that servers on older releases still take a release as this checkout
# makes it: the code that fetches and verifies one, as it was in each old
# tag, must accept it. As a control, the same release with one more key in
# release.json must be refused.
#   sh scripts/compat-release.sh [--dist DIR] [TAG or commit ...]
#       --dist  the release to try, as scripts/release.sh left it (default:
#               one with made-up binaries)
#       TAG     the old releases (default: v0.17.4, v0.18.0 and v0.18.1)
# It signs a copy with keys made for the run and serves it on a loopback
# address. An old release that is missing is a failure.
set -eu

fail() { echo "compat-release.sh: $*" >&2; exit 1; }

dist=
if [ "${1:-}" = --dist ]; then
	dist=${2:?usage: sh scripts/compat-release.sh [--dist DIR] [TAG ...]}
	shift 2
	[ -f "$dist/release.json" ] || fail "$dist holds no release"
fi
[ $# -gt 0 ] || set -- refs/tags/v0.17.4 refs/tags/v0.18.0 refs/tags/v0.18.1
for old in "$@"; do
	git rev-parse --verify --quiet "$old^{commit}" >/dev/null || fail "$old is missing; fetch the tags (git fetch --tags)"
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

tool=$tmp/releasesign
go build -o "$tool" ./tools/releasesign
"$tool" keygen "$tmp/root" >/dev/null
"$tool" keygen "$tmp/signing" >/dev/null
sign() { COMPAT_KEY=$(cat "$tmp/signing.key") "$tool" sign --key-env COMPAT_KEY "$1/SHA256SUMS"; }

new=$tmp/new
if [ -n "$dist" ]; then
	cp -R "$dist" "$new"
	field() { sed -n "s/.*\"$1\":\"*\\([^\",}]*\\).*/\\1/p" "$dist/release.json"; }
	version=$(field version) commit=$(field commit) schema=$(field schema)
	[ -f "$new/security-notice.json" ] || fail "$dist has no security-notice.json"
else
	mkdir "$new"
	for arch in amd64 arm64; do
		for bin in sheerglassd sheerglass-agent sheerglass; do
			echo "$bin for $arch" >"$new/$bin-linux-$arch"
		done
	done
	cp release/security.json "$new/security-notice.json"
	version=v0.99.0 commit=$(git rev-parse HEAD) schema=99
fi
rm -f "$new/SHA256SUMS" "$new/SHA256SUMS.sig"
cp "$tmp/signing.pub" "$new/signing-keys.pub"
"$tool" sign-keys --root-key "$tmp/root.key" "$new/signing-keys.pub"
"$tool" dist --version "$version" --commit "$commit" --schema "$schema" --dir "$new"
sign "$new"

bad=$tmp/bad
cp -R "$new" "$bad"
sum() { sha256sum <"$bad/release.json" | cut -c1-64; }
was=$(sum)
sed 's/^{/{"notice":1,/' "$new/release.json" >"$bad/release.json"
sed "s/^$was  release.json\$/$(sum)  release.json/" "$new/SHA256SUMS" >"$bad/SHA256SUMS"
sign "$bad"

n=0
for old in "$@"; do
	n=$((n + 1))
	mod=$tmp/old$n
	mkdir "$mod"
	git archive "$old" go.mod go.sum internal/release | tar -x -C "$mod"
	mkdir "$mod/compat"
	cp tools/releasesign/compat/main.go "$mod/compat/"
	(cd "$mod" && go build -o "$tmp/compat$n" ./compat)
	echo "${old#refs/tags/}:"
	"$tmp/compat$n" "$new" "$tmp/root.pub"
	"$tmp/compat$n" "$bad" "$tmp/root.pub" 'unknown field "notice"'
done
