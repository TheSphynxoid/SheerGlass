#!/usr/bin/env bash
# verify.sh <version> <arch> <dir>: downloads the SheerGlass CLI of release
# <version> for linux/<arch> and installs it as <dir>/sheerglass only once
# the release's signature chain holds, as `sheerglassd update` checks it:
#   1. a root key (rootkeys.txt beside this script, or SHEERGLASS_ROOT_KEYS)
#      signs signing-keys.pub;
#   2. a key in signing-keys.pub signs SHA256SUMS;
#   3. signing-keys.pub, signing-keys.pub.sig and release.json each have
#      their line in SHA256SUMS, and their hashes match it;
#   4. release.json names <version> (another release's signed files served
#      under <version>'s path are refused);
#   5. the binary's hash is its line in SHA256SUMS;
#   6. and, when SHEERGLASS_CLI_SHA256 is set, the binary's hash is that.
# Keys and signatures are standard base64 of raw ed25519 keys and
# signatures, one per line. Any failure, a check's or an unexpected one,
# prints "sheerglass action: <check> failed", leaves no binary in <dir>
# and no work directory, and exits non-zero. Linux runners only.
set -euo pipefail

version=${1:-}
arch=${2:-}
dir=${3:-}

work=
reported=
# cleanup runs on every exit. On a failure, whatever it was, it removes
# <dir>/sheerglass too: a CLI is left there only once this version's
# whole chain verified, never an earlier one or a half-moved file.
cleanup() {
	local status=$?
	trap - EXIT
	if [ "$status" -ne 0 ]; then
		if [ -z "$reported" ]; then
			echo "sheerglass action: verify.sh (exit $status) failed" >&2
		fi
		if [ -n "$dir" ] && [ -d "$dir" ]; then
			rm -f -- "$dir/sheerglass"
		fi
	fi
	if [ -n "$work" ]; then
		rm -rf -- "$work"
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# fail names the check that failed and exits; cleanup removes the CLI.
fail() {
	echo "sheerglass action: $1 failed" >&2
	reported=1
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

# The verifier needs openssl 3's pkeyutl -verify -rawin with ed25519
# (OpenSSL 1.1.1 has no -rawin). Check that up front, on RFC 8032's
# test 2 (a public test vector: the message is the one byte 0x72), so an
# openssl that cannot verify is named as the cause rather than read as a
# bad signature; a tampered message must fail.
selftest() {
	local d="$work/selftest"
	mkdir -p "$d/key"
	echo 'PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=' >"$d/key.txt"
	echo 'kqAJqfDUyrhyDoILX2QlQKKye1QWUD+Ps3YiI+vbadoIWsHkPhWZbkWPNhPQ8R2MOHsurrQwKu6wDSkWErsMAA==' >"$d/sig"
	printf '\x72' >"$d/msg"
	printf '\x73' >"$d/bad"
	pems "$d/key.txt" "$d/key" || return 1
	verify_any "$d/msg" "$d/sig" "$d/key" || return 1
	! verify_any "$d/bad" "$d/sig" "$d/key"
}
selftest || fail "openssl check (openssl cannot verify ed25519 with pkeyutl -verify -rawin; OpenSSL 3.0 or later is needed)"

# Small files are capped at 1 MiB, the binary at 256 MiB.
for f in SHA256SUMS SHA256SUMS.sig signing-keys.pub signing-keys.pub.sig release.json "$bin"; do
	max=1048576
	if [ "$f" = "$bin" ]; then
		max=268435456
	fi
	curl --fail --silent --show-error --location --proto '=http,https' --proto-redir '=http,https' --retry 3 \
		--max-filesize "$max" --output "$work/$f" "$base/$version/$f" >/dev/null 2>&1 ||
		fail "download of $f"
done

[ -r "$roots" ] && pems "$roots" "$work/roots" || fail "root keys check ($roots)"
verify_any "$work/signing-keys.pub" "$work/signing-keys.pub.sig" "$work/roots" ||
	fail "signing-keys.pub signature check"
pems "$work/signing-keys.pub" "$work/signing" || fail "signing-keys.pub signature check (no key in it)"
verify_any "$work/SHA256SUMS" "$work/SHA256SUMS.sig" "$work/signing" ||
	fail "SHA256SUMS signature check"

# listed prints the hash of file $1's line in SHA256SUMS,
# "<64 lowercase hex>  <name>", and fails unless it is there exactly once.
listed() {
	awk -v n="$1" '$0 ~ /^[0-9a-f]+  / && length($0) > 66 && substr($0, 65, 2) == "  " && substr($0, 67) == n { print substr($0, 1, 64); c++ }
		END { if (c != 1) exit 1 }' "$work/SHA256SUMS"
}

# sum_check fails unless file $1's hash is its line in SHA256SUMS.
sum_check() {
	local want got
	want=$(listed "$1") || fail "SHA256SUMS hash check of $1 (not listed once)"
	got=$(sha256sum -- "$work/$1" | cut -d' ' -f1)
	[ "$got" = "$want" ] || fail "SHA256SUMS hash check of $1"
}

# As sheerglassd update does: the signed bundle, its signature and the
# manifest are bound into SHA256SUMS, then the manifest names the version
# asked for.
for f in signing-keys.pub signing-keys.pub.sig release.json; do
	sum_check "$f"
done
# release.json is what tools/releasesign writes (json.Marshal of
# release.Manifest): {"version":"vX.Y.Z","commit":"<40 hex>","schema":N}.
manifest=$(<"$work/release.json")
re='^\{"version":"(v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))","commit":"[0-9a-f]{40}","schema":[1-9][0-9]*\}$'
[[ $manifest =~ $re ]] || fail "release.json version check (not a release manifest)"
[ "${BASH_REMATCH[1]}" = "$version" ] || fail "release.json version check (${BASH_REMATCH[1]}, want $version)"

sum_check "$bin"
got=$(sha256sum -- "$work/$bin" | cut -d' ' -f1)
if [ -n "$cli_sha" ] && [ "$got" != "${cli_sha,,}" ]; then
	fail "cli-sha256 check"
fi

chmod 0755 "$work/$bin"
mv -f -- "$work/$bin" "$dir/sheerglass"
echo "sheerglass action: verified sheerglass $version for linux/$arch ($got)"
