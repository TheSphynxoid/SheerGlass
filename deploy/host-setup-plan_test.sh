#!/bin/sh
# Tests host-setup-plan.sh with fake LVM and mount tools on PATH; nothing
# touches the real host. Run: sh deploy/host-setup-plan_test.sh
# shellcheck runs too when it is installed.
set -u

here=$(cd "$(dirname "$0")" && pwd)
script=$here/host-setup-plan.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

fail() {
	printf 'FAIL: %s\n' "$*"
	fails=$((fails + 1))
}

if command -v shellcheck >/dev/null 2>&1; then
	shellcheck "$script" "$0" || fail "shellcheck"
else
	echo "SKIP: shellcheck is not installed"
fi
sh -n "$script" || fail "sh -n"

# Fakes. Commands that change the host append to $LOG; vgs and lvs read
# FAKE_VG_FREE (bytes; unset: no such volume group) and FAKE_LV_EXISTS.
bin=$tmp/bin
mkdir -p "$bin"
for c in lvcreate mkfs.ext4 mount systemctl findmnt; do
	printf '#!/bin/sh\necho "%s $*" >>"$LOG"\n' "$c" >"$bin/$c"
done
cat >"$bin/vgs" <<'EOF'
#!/bin/sh
[ -n "${FAKE_VG_FREE:-}" ] || { echo "Volume group not found" >&2; exit 5; }
echo "  $FAKE_VG_FREE  "
EOF
cat >"$bin/lvs" <<'EOF'
#!/bin/sh
[ -n "${FAKE_LV_EXISTS:-}" ] || exit 5
echo "  sheerglass"
EOF
cat >"$bin/id" <<'EOF'
#!/bin/sh
echo "${FAKE_UID:-0}"
EOF
chmod +x "$bin"/*

g=1073741824
case_dir=
out=
code=0

# plan runs the script in a fresh case directory with FAKE_* from the
# environment; $out is its output, $code its exit status.
plan() {
	case_dir=$(mktemp -d "$tmp/case.XXXXXX")
	: >"$case_dir/log"
	printf '# existing\n/dev/sda1 / ext4 defaults 0 1\n' >"$case_dir/fstab"
	out=$(PATH="$bin:$PATH" LOG="$case_dir/log" sh "$script" \
		--mount "$case_dir/srv/sheerglass" --fstab "$case_dir/fstab" "$@" 2>&1)
	code=$?
}

nothing_changed() { # name
	[ ! -s "$case_dir/log" ] || fail "$1: ran $(cat "$case_dir/log")"
	[ ! -e "$case_dir/srv" ] || fail "$1: created the mount point"
	[ "$(wc -l <"$case_dir/fstab")" -eq 2 ] || fail "$1: changed the fstab"
}

contains() { # name text
	case $out in
	*"$2"*) ;;
	*) fail "$1: output lacks '$2': $out" ;;
	esac
}

# Dry run: prints the default plan, changes nothing.
export FAKE_VG_FREE=$((400 * g))
plan
[ "$code" -eq 0 ] || fail "dry run exit $code: $out"
contains "dry run" "lvcreate -L 300G -n sheerglass vg"
contains "dry run" "mkfs.ext4 -L sheerglass /dev/vg/sheerglass"
contains "dry run" "/dev/vg/sheerglass $case_dir/srv/sheerglass ext4 defaults,nofail 0 2' >> $case_dir/fstab"
contains "dry run" "mount $case_dir/srv/sheerglass"
contains "dry run" "Nothing was changed"
nothing_changed "dry run"

# Sizes and names are flags.
plan --size 50G --vg data --lv sg
[ "$code" -eq 0 ] || fail "flags exit $code: $out"
contains "flags" "lvcreate -L 50G -n sg data"
nothing_changed "flags"

# Refusals: less free space than requested.
plan --size 500G
[ "$code" -eq 2 ] || fail "short vg exit $code"
contains "short vg" "less than the 500G"
nothing_changed "short vg"
plan --size 500G --apply
[ "$code" -eq 2 ] || fail "short vg --apply exit $code"
nothing_changed "short vg --apply"

# The mount point exists.
plan
mkdir -p "$case_dir/srv/sheerglass"
out=$(PATH="$bin:$PATH" LOG="$case_dir/log" sh "$script" \
	--mount "$case_dir/srv/sheerglass" --fstab "$case_dir/fstab" --apply 2>&1)
code=$?
[ "$code" -eq 2 ] || fail "mount point exists exit $code"
contains "mount point exists" "already exists"
[ ! -s "$case_dir/log" ] || fail "mount point exists: ran $(cat "$case_dir/log")"

# The logical volume exists; no volume group; bad size; fstab entry.
export FAKE_LV_EXISTS=1
plan --apply
unset FAKE_LV_EXISTS
[ "$code" -eq 2 ] || fail "lv exists exit $code"
contains "lv exists" "vg/sheerglass already exists"
nothing_changed "lv exists"
FAKE_VG_FREE=
plan
FAKE_VG_FREE=$((400 * g))
[ "$code" -eq 2 ] || fail "no vg exit $code"
contains "no vg" "volume group 'vg' not found"
for bad in 300 300X 0G G -1G 9999999G; do
	plan --size "$bad"
	[ "$code" -eq 2 ] || fail "size $bad exit $code"
	nothing_changed "size $bad"
done
plan --vg '-x'
[ "$code" -eq 2 ] || fail "vg -x exit $code"
plan --mount relative/path
[ "$code" -eq 2 ] || fail "relative mount exit $code"

# --apply needs root.
export FAKE_UID=1000
plan --apply
unset FAKE_UID
[ "$code" -eq 2 ] || fail "non-root --apply exit $code"
contains "non-root" "must run as root"
nothing_changed "non-root"

# --apply runs the plan, in order.
plan --apply
[ "$code" -eq 0 ] || fail "apply exit $code: $out"
want="lvcreate -L 300G -n sheerglass vg
mkfs.ext4 -L sheerglass /dev/vg/sheerglass
systemctl daemon-reload
mount $case_dir/srv/sheerglass
findmnt $case_dir/srv/sheerglass"
[ "$(cat "$case_dir/log")" = "$want" ] || fail "apply ran: $(cat "$case_dir/log")"
[ -d "$case_dir/srv/sheerglass" ] || fail "apply did not create the mount point"
[ "$(tail -n 1 "$case_dir/fstab")" = "/dev/vg/sheerglass $case_dir/srv/sheerglass ext4 defaults,nofail 0 2" ] ||
	fail "fstab: $(cat "$case_dir/fstab")"

# A second run refuses: the fstab entry and the mount point exist.
rmdir "$case_dir/srv/sheerglass"
out=$(PATH="$bin:$PATH" LOG="$case_dir/log" sh "$script" \
	--mount "$case_dir/srv/sheerglass" --fstab "$case_dir/fstab" 2>&1)
code=$?
[ "$code" -eq 2 ] || fail "fstab entry exit $code"
contains "fstab entry" "already has an entry"

if [ "$fails" -ne 0 ]; then
	echo "host-setup-plan_test: $fails failure(s)"
	exit 1
fi
echo "host-setup-plan_test: ok"
