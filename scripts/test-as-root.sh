#!/bin/sh
# Runs the tests that need root on Linux, which skip as any other user: what
# root's commands leave in the state folder (bind-key, rotate-keys, the state
# access of scrub and clear-setting), the restore's change of owner of a
# tree, the backup's and the import's guard against links in a volume (and
# on what is mounted inside one), the upgrade's work copy in memory, the
# agent's no-dump mark, and the release token's owner warning as root sees
# it. From the repository's root:
#   sh scripts/test-as-root.sh
# Each package's test binary is built as the caller (no file of root's in
# the build cache), then run as root from the package's folder: with sudo,
# unless the caller is root. Every test listed must pass: one that skips,
# fails or does not run fails this.
set -eu

fail() { echo "test-as-root.sh: $*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || fail "these tests are for Linux"
sudo=
[ "$(id -u)" = 0 ] || sudo=sudo

# PACKAGE TEST... , one package a line.
list='./cmd/sheerglassd TestRootLeavesTheDatabaseFilesTheServers TestMasterRotationKeepsTheServersOwner TestRootLeavesTheStateFolderTheServers TestNoteIsTheServersAsItIsWritten TestGiveBackOnlyItsOwnNames
./internal/backup TestOwnTreeAsRoot TestVolumeToolsNeverFollowALinkInTheVolume TestVolumeToolsSeeWhatIsMountedInsideTheVolume
./internal/upgrade TestWorkCopyInMemory TestMemoryRunsLow
./internal/nodump TestProcessNotDumpable
./internal/nofollow TestGuardTreeRemountsEachMountWithoutMountSetattr
./internal/config TestReadReleaseTokenWarnsOfALooseFile'

root=$(pwd)
bin=$(mktemp -d)
trap 'rm -rf -- "$bin"' EXIT
chmod 755 "$bin"
echo "$list" | while read -r pkg names; do
	name=$(echo "$pkg" | tr ./ __)
	go test -c -o "$bin/$name.test" "$pkg" || exit 1
	re="^($(echo "$names" | tr ' ' '|'))\$"
	out="$bin/$name.out"
	(cd "$root/$pkg" && $sudo "$bin/$name.test" -test.run "$re" -test.count=1 -test.v -test.timeout=10m) >"$out" 2>&1 || {
		cat "$out"
		fail "$pkg failed"
	}
	cat "$out"
	for n in $names; do
		grep -q -- "^--- PASS: $n " "$out" || fail "$pkg: $n did not pass (it skipped, or did not run)"
	done
done
