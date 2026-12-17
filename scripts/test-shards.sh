#!/bin/sh
# Runs a package's tests in parts, each in a process of its own: go test runs
# the tests of one package one after the other, and internal/api has many.
# From the repository's root:
#   sh scripts/test-shards.sh [-race] [-timeout D] PACKAGE N
#       all N parts, at the same time
#   sh scripts/test-shards.sh [-race] [-timeout D] PACKAGE K/N
#       part K of N alone (a job of a CI matrix)
#   sh scripts/test-shards.sh [-race] [-timeout D] others PACKAGE ...
#       go test of every package but the ones named
# D is the limit of each part, or of each package (default 10m, as go test's).
#
# It runs what go test runs: tests, fuzz tests (their seeds) and examples, no
# benchmarks. The test binary names its tests itself, so a new test is in a
# part without being listed anywhere. At the end each test of a part must have
# passed (or skipped itself) exactly once: a test that did not run, a part
# without tests and a list that cannot be read are failures.
set -eu

fail() { echo "test-shards.sh: $*" >&2; exit 1; }
usage() { sed -n '5,10s/^# *//p' "$0" >&2; exit 2; }

race= timeout=10m
while [ $# -gt 0 ]; do
	case $1 in
	-race) race=1; shift ;;
	-timeout) [ $# -ge 2 ] || usage; timeout=$2; shift 2 ;;
	-*) usage ;;
	*) break ;;
	esac
done
[ $# -ge 2 ] || usage

# go_test runs go test with the flags of this run. The race detector leaves
# out SQLite (C turned into Go), the C library under it and argon2: they took
# most of a race run's time, and no line of ours is in them. Our code, the
# SQLite driver and database/sql stay watched. The nightly stress run
# (.github/workflows/stress.yml) watches those three as well.
go_test() {
	if [ -n "$race" ]; then
		CGO_ENABLED=1 go test -race -gcflags=modernc.org/sqlite/lib=-race=false \
			-gcflags=modernc.org/libc=-race=false -gcflags=golang.org/x/crypto/argon2=-race=false "$@"
	else
		go test "$@"
	fi
}

tmp=$(mktemp -d)
pids=
trap 'rm -rf "$tmp"' EXIT
trap '[ -z "$pids" ] || kill $pids 2>/dev/null || :; exit 1' HUP INT TERM

if [ "$1" = others ]; then
	shift
	go list ./... >"$tmp/all" || fail "go list failed"
	go list "$@" >"$tmp/named" || fail "go list failed"
	while read -r p; do
		grep -qxF "$p" "$tmp/all" || fail "$p is not one of ./..."
	done <"$tmp/named"
	grep -vxF -f "$tmp/named" "$tmp/all" >"$tmp/others" || fail "no other package"
	# shellcheck disable=SC2046 # one argument for each package
	go_test -timeout "$timeout" $(cat "$tmp/others")
	exit
fi

[ $# -eq 2 ] || usage
pkg=$1
case $2 in
*/*) only=${2%%/*} n=${2#*/} ;;
*) only= n=$2 ;;
esac
for x in "$n" "${only:-1}"; do
	case $x in '' | 0* | *[!0-9]*) fail "$2 is neither N nor K/N" ;; esac
done
[ "${only:-1}" -le "$n" ] || fail "there is no part $only of $n"

dir=$(go list -f '{{.Dir}}' "$pkg") || fail "go list failed"
bin=$tmp/shards.test$(go env GOEXE)
go_test -c -o "$bin" "$pkg"
[ -f "$bin" ] || fail "$pkg has no tests"

(cd "$dir" && "$bin" -test.list .) >"$tmp/out" || fail "$pkg does not list its tests"
tr -d '\r' <"$tmp/out" | grep -v '^Benchmark' >"$tmp/list" || fail "$pkg lists no tests"
if grep -nvE '^(Test|Fuzz|Example)[^[:space:]]*$' "$tmp/list" >&2; then
	fail "these lines of $pkg's list are no tests"
fi

# The parts take turns along the list. It is in the order of the source, where
# neighbours take about as long as each other. A name that the package and its
# _test package share counts twice and stays in one part, as -test.run takes
# both.
k=0
while [ $((k += 1)) -le "$n" ]; do
	awk -v n="$n" -v k="$k" '!($0 in part) { part[$0] = names++ % n + 1 } part[$0] == k' "$tmp/list" >"$tmp/part.$k"
	[ -s "$tmp/part.$k" ] || fail "part $k of $n has no tests"
done
cat "$tmp"/part.* | LC_ALL=C sort >"$tmp/parts"
LC_ALL=C sort "$tmp/list" | cmp - "$tmp/parts" || fail "the parts are not the whole list"

# run_part K runs part K and says whether each of its tests ended well once.
# The whole name is matched, so TestA does not take TestAB along. In the
# binary's output a \026 stands before each line of the test framework's own.
run_part() {
	names=$(LC_ALL=C sort -u "$tmp/part.$1" | paste -sd '|' -)
	start=$(date +%s)
	code=0
	(cd "$dir" && exec "$bin" -test.run "^($names)\$" -test.v=test2json \
		-test.timeout "$timeout" -test.paniconexit0) >"$tmp/out.$1" 2>&1 </dev/null || code=$?
	awk -F '\026' '{
		for (i = 2; i <= NF; i++)
			if ($i ~ /^--- (PASS|SKIP): [^ \/]+ \(/) { split($i, word, " "); print word[3] }
	}' "$tmp/out.$1" | LC_ALL=C sort >"$tmp/ended.$1"
	LC_ALL=C sort "$tmp/part.$1" >"$tmp/want.$1"
	LC_ALL=C comm -3 "$tmp/want.$1" "$tmp/ended.$1" >"$tmp/diff.$1"
	if [ "$code" -eq 0 ] && [ ! -s "$tmp/diff.$1" ]; then
		echo "$(($(wc -l <"$tmp/ended.$1"))) tests ran in $(($(date +%s) - start)) s" >"$tmp/ok.$1"
	else
		echo "exit code $code after $(($(date +%s) - start)) s" >"$tmp/bad.$1"
	fi
}

if [ -n "$only" ]; then
	run_part "$only"
	set -- "$only"
else
	set --
	k=0
	while [ $((k += 1)) -le "$n" ]; do
		run_part "$k" &
		pids="$pids $!"
		set -- "$@" "$k"
	done
	for pid in $pids; do
		wait "$pid" || :
	done
	pids=
fi

# Only a part that wrote ok.K is good: one that was killed wrote nothing.
bad=0
for k in "$@"; do
	[ ! -f "$tmp/ok.$k" ] || continue
	bad=1
	echo "=== $pkg, part $k of $n, its whole output:"
	tr -d '\026' <"$tmp/out.$k" || :
done
for k in "$@"; do
	if [ -f "$tmp/ok.$k" ]; then
		echo "ok    $pkg, part $k of $n: $(cat "$tmp/ok.$k")"
		continue
	fi
	echo "FAIL  $pkg, part $k of $n: $(cat "$tmp/bad.$k" || echo "it did not end")"
	tr -d '\026' <"$tmp/out.$k" | grep -E '^ *--- FAIL: |^panic: |^WARNING: DATA RACE' || :
	if [ -s "$tmp/diff.$k" ]; then
		echo "Did not pass, or (indented) ran without being asked to:"
		cat "$tmp/diff.$k"
	fi
done
[ "$bad" -eq 0 ] || exit 1
ran=$(for k in "$@"; do cat "$tmp/ended.$k"; done | wc -l)
echo "ok    $pkg: $((ran)) of its $(($(wc -l <"$tmp/list"))) tests ran"
