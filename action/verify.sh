#!/usr/bin/env bash
# verify.sh <version> <arch> <dir>: downloads the SheerGlass CLI of release
# <version> for linux/<arch> and installs it as <dir>/sheerglass only once
# the release's signature chain holds, as `sheerglassd update` checks it:
#   1. a root key (rootkeys.txt beside this script, or SHEERGLASS_ROOT_KEYS)
#      signs signing-keys.pub;
#   2. a key in signing-keys.pub signs SHA256SUMS;
#   3. the binary's hash is its line in SHA256SUMS;
#   4. and, when SHEERGLASS_CLI_SHA256 is set, the binary's hash is that.
# Keys and signatures are standard base64 of raw ed25519 keys and
# signatures, one per line. Any failure prints
# "sheerglass action: <check> failed", leaves no binary in <dir>, and exits
# non-zero. Linux runners only.
set -euo pipefail

version=${1:-}
arch=${2:-}
dir=${3:-}

work=
cleanup() {
	if [ -n "$work" ]; then
		rm -rf -- "$work"
	fi
}
trap cleanup EXIT

# fail names the check that failed, removes any CLI from <dir> (this
# version's did not verify) and exits.
fail() {
	echo "sheerglass action: $1 failed" >&2
	if [ -n "$dir" ]; then
		rm -f -- "$dir/sheerglass"
	fi
	exit 1
}

if [ "${RUNNER_OS:-}" != Linux ]; then
	fail "runner check (${RUNNER_OS:-unknown}: the SheerGlass Action runs on Linux runners only)"
fi
if ! [[ $version =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
	fail "version check (want vMAJOR.MINOR.PATCH)"
fi
case $arch in
amd64 | arm64) ;;
*) fail "architecture check (want amd64 or arm64)" ;;
esac
if [ -z "$dir" ] || ! [ -d "$dir" ]; then
	fail "directory check (usage: verify.sh <version> <arch> <dir>)"
fi
cli_sha=${SHEERGLASS_CLI_SHA256:-}
if [ -n "$cli_sha" ] && ! [[ $cli_sha =~ ^[0-9a-fA-F]{64}$ ]]; then
	fail "cli-sha256 check (want 64 hex digits)"
fi
for tool in curl openssl sha256sum base64; do
	command -v "$tool" >/dev/null 2>&1 || fail "tool check ($tool is not installed)"
done

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
roots=${SHEERGLASS_ROOT_KEYS:-$here/rootkeys.txt}
base=${SHEERGLASS_RELEASE_BASE:-https://github.com/TheSphynxoid/SheerGlass/releases/download}
base=${base%/}

work=$(mktemp -d "$dir/.sheerglass-verify.XXXXXX")
bin=sheerglass-linux-$arch

for f in "$bin" SHA256SUMS SHA256SUMS.sig signing-keys.pub signing-keys.pub.sig; do
	curl --fail --silent --show-error --location --proto '=http,https' --proto-redir '=http,https' --retry 3 \
		--max-filesize 268435456 --output "$work/$f" "$base/$version/$f" >/dev/null 2>&1 ||
		fail "download of $f"
done

# pems writes each base64 ed25519 key of file $1 (one a line; blank lines
# and # comments skipped) as a PEM public key into directory $2: the DER
# SubjectPublicKeyInfo prefix 302a300506032b6570032100, then the 32 bytes.
pems() {
	local n=0 line raw
	mkdir -p "$2"
	while IFS= read -r line || [ -n "$line" ]; do
		line=${line//[[:space:]]/}
		if [ -z "$line" ] || [ "${line:0:1}" = "#" ]; then
			continue
		fi
		n=$((n + 1))
		raw="$2/$n.raw"
		printf '%s' "$line" | base64 -d >"$raw" 2>/dev/null || return 1
		[ "$(wc -c <"$raw")" -eq 32 ] || return 1
		{
			echo "-----BEGIN PUBLIC KEY-----"
			{
				printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'
				cat "$raw"
			} | base64 -w0
			echo
			echo "-----END PUBLIC KEY-----"
		} >"$2/$n.pem"
	done <"$1"
	[ "$n" -gt 0 ]
}

# verify_any reports whether signature file $2 (base64 of a raw ed25519
# signature, one line) signs file $1 under any PEM key in directory $3.
verify_any() {
	local sig="$work/sig.raw" key
	base64 -d <"$2" >"$sig" 2>/dev/null || return 1
	[ "$(wc -c <"$sig")" -eq 64 ] || return 1
	for key in "$3"/*.pem; do
		if openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$1" -sigfile "$sig" >/dev/null 2>&1; then
			return 0
		fi
	done
	return 1
}

[ -r "$roots" ] && pems "$roots" "$work/roots" || fail "root keys check ($roots)"
verify_any "$work/signing-keys.pub" "$work/signing-keys.pub.sig" "$work/roots" ||
	fail "signing-keys.pub signature check"
pems "$work/signing-keys.pub" "$work/signing" || fail "signing-keys.pub signature check (no key in it)"
verify_any "$work/SHA256SUMS" "$work/SHA256SUMS.sig" "$work/signing" ||
	fail "SHA256SUMS signature check"

# The binary's line: "<64 lowercase hex>  <name>", exactly once.
want=$(awk -v n="$bin" 'length($0) > 66 && substr($0, 65, 2) == "  " && substr($0, 67) == n { print substr($0, 1, 64); c++ }
	END { if (c != 1) exit 1 }' "$work/SHA256SUMS") || fail "SHA256SUMS hash check of $bin (not listed once)"
got=$(sha256sum "$work/$bin" | cut -d' ' -f1)
[ "$got" = "$want" ] || fail "SHA256SUMS hash check of $bin"
if [ -n "$cli_sha" ] && [ "$got" != "${cli_sha,,}" ]; then
	fail "cli-sha256 check"
fi

chmod 0755 "$work/$bin"
mv -f -- "$work/$bin" "$dir/sheerglass"
echo "sheerglass action: verified sheerglass $version for linux/$arch ($got)"
