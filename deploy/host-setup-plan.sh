#!/bin/sh
# host-setup-plan.sh: the one host change SheerGlass needs, an LVM volume
# for its data root. It prints the plan and changes nothing; it runs the
# plan only when the owner adds --apply (as root). SheerGlass itself never
# creates or resizes LVM volumes.
#
#   sh host-setup-plan.sh [--vg vg] [--size 300G] [--lv sheerglass]
#                         [--mount /srv/sheerglass] [--fstab /etc/fstab] [--apply]
#
# It refuses (exit 2) when the volume group has less free space than --size,
# when the logical volume already exists, when the mount point exists or
# when the fstab already names it.
set -eu

vg=vg
size=300G
lv=sheerglass
mnt=/srv/sheerglass
fstab=/etc/fstab
apply=0

usage() {
	sed -n '7,8p' "$0" >&2
	exit 2
}

refuse() {
	printf 'host-setup-plan: refusing: %s\n' "$*" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case $1 in
	--vg | --size | --lv | --mount | --fstab)
		[ $# -ge 2 ] || usage
		case $1 in
		--vg) vg=$2 ;;
		--size) size=$2 ;;
		--lv) lv=$2 ;;
		--mount) mnt=$2 ;;
		--fstab) fstab=$2 ;;
		esac
		shift 2
		;;
	--apply)
		apply=1
		shift
		;;
	*) usage ;;
	esac
done

# Names and paths are checked before they reach any command.
for n in "$vg" "$lv"; do
	case $n in
	'' | -* | *[!A-Za-z0-9_.+-]*) refuse "bad volume name '$n'" ;;
	esac
done
case $mnt in
/*) ;;
*) refuse "mount point '$mnt' is not an absolute path" ;;
esac
case $mnt in
*[!A-Za-z0-9_./-]* | */ | *//*) refuse "mount point '$mnt' must be a plain absolute path" ;;
esac

# --size: a whole number with a K, M, G or T suffix (powers of 1024, as
# lvcreate -L reads them).
num=${size%?}
unit=${size#"$num"}
case $num in
'' | 0* | *[!0-9]*) refuse "size '$size' must be like 300G" ;;
esac
[ ${#num} -le 6 ] || refuse "size '$size' is too large"
case $unit in
K | k) mult=1024 ;;
M | m) mult=1048576 ;;
G | g) mult=1073741824 ;;
T | t) mult=1099511627776 ;;
*) refuse "size '$size' must end in K, M, G or T" ;;
esac
want=$((num * mult))

# Read-only checks.
free=$(vgs --noheadings --nosuffix --units b -o vg_free "$vg" 2>/dev/null) ||
	refuse "volume group '$vg' not found (vgs failed; run as root)"
free=$(printf '%s' "$free" | tr -d ' \t\n')
case $free in
'' | *[!0-9]*) refuse "cannot read the free space of '$vg' (vgs said '$free')" ;;
esac
[ "$free" -ge "$want" ] ||
	refuse "volume group '$vg' has $free bytes free, less than the $size ($want bytes) requested"
if lvs --noheadings -o lv_name "$vg/$lv" >/dev/null 2>&1; then
	refuse "logical volume $vg/$lv already exists"
fi
[ ! -e "$mnt" ] || refuse "$mnt already exists"
if [ -e "$fstab" ] && awk -v m="$mnt" '$1 !~ /^#/ && $2 == m { found = 1 } END { exit !found }' "$fstab"; then
	refuse "$fstab already has an entry for $mnt"
fi

dev=/dev/$vg/$lv
# nofail: the box still boots if the volume is missing; the agent unit's
# RequiresMountsFor keeps the agent off an unmounted data root.
line="$dev $mnt ext4 defaults,nofail 0 2"

step() {
	printf '  %s\n' "$*"
	[ "$apply" -eq 0 ] || "$@"
}

add_fstab() {
	printf "  echo '%s' >> %s\n" "$line" "$fstab"
	[ "$apply" -eq 0 ] || printf '%s\n' "$line" >>"$fstab"
}

if [ "$apply" -eq 1 ]; then
	[ "$(id -u)" -eq 0 ] || refuse "--apply must run as root"
	echo "Applying the SheerGlass host setup ($vg has $free bytes free):"
else
	echo "SheerGlass host setup plan ($vg has $free bytes free). Nothing will be changed:"
fi
step lvcreate -L "$size" -n "$lv" "$vg"
step mkfs.ext4 -L "$lv" "$dev"
step mkdir -p "$mnt"
add_fstab
step systemctl daemon-reload
step mount "$mnt"
step findmnt "$mnt"
if [ "$apply" -eq 0 ]; then
	echo "Nothing was changed. To run this plan, the owner runs it as root with --apply."
fi
