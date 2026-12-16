#!/bin/sh
# The GitHub security advisory of one entry in release/security.json, made
# from that entry (docs/releasing.md, "The order of a security fix").
#   sh scripts/advisory.sh draft SG-YYYY-NNN     makes a private draft, or
#       gives the one the entry names the entry's text
#   sh scripts/advisory.sh publish SG-YYYY-NNN   publishes it, once every
#       release that carries the fix is published
#   sh scripts/advisory.sh check SG-YYYY-NNN     compares the advisory, the
#       release notes and the notice of each of those releases, and the
#       newest notice; sends nothing
# It calls gh as you: gh must be signed in with an account that manages the
# repository's advisories. Before it sends anything it shows it and asks.
set -eu

# With these set, gh prints its requests.
unset GH_DEBUG DEBUG

fail() { echo "advisory.sh: $*" >&2; exit 1; }

cmd=${1:-} id=${2:-}
case "$cmd" in draft | publish | check) ;; *) cmd= ;; esac
if [ $# -ne 2 ] || [ -z "$cmd" ]; then
	echo "usage: sh scripts/advisory.sh draft|publish|check SG-YYYY-NNN" >&2
	exit 2
fi

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

entry() { go run ./tools/releasesign advisory --id "$id" --print "$1"; }
compare() { go run ./tools/releasesign advisory-check --id "$id" --github "$tmp/github.json" --releases "$tmp/releases" --for "$1"; }
api() { gh api --hostname github.com -H "X-GitHub-Api-Version: 2022-11-28" "$@"; }

# confirm shows what is sent and where, then what compare said about it, and
# wants the command's name typed.
confirm() {
	printf '\nThis goes to GitHub (%s):\n\n' "$1"
	entry text
	if [ -s "$tmp/hint" ]; then
		echo
		cat "$tmp/hint"
	fi
	printf '\nType %s to send it: ' "$cmd"
	read -r answer || answer=
	[ "$answer" = "$cmd" ] || fail "nothing was sent"
}

# todo keeps what compare says: the first line in $todo, the rest for confirm.
todo() {
	compare "$1" >"$tmp/said"
	todo=$(sed -n 1p "$tmp/said")
	sed 1d "$tmp/said" >"$tmp/hint"
}

repo=$(entry repo)
ghsa=$(entry ghsa)
advisories="repos/$repo/security-advisories"

if [ -z "$ghsa" ]; then
	[ "$cmd" = draft ] || fail "the entry $id names no advisory: run draft first, and put the id it prints in the entry"
	api --paginate "$advisories?per_page=100" >"$tmp/github.json" || fail "GitHub gave no list of advisories"
	compare new
	entry request >"$tmp/request.json"
	confirm "a new private draft, which only maintainers see"
	again="Run this again: it says so if the draft was made after all"
	new=$(api --method POST "$advisories" --input "$tmp/request.json" --jq .ghsa_id) ||
		fail "GitHub did not confirm the draft. $again"
	case "$new" in
	*[!A-Za-z0-9-]*) new= ;;
	esac
	printf '%s\n' "$new" | grep -Eq '^GHSA(-[0-9a-z]{4}){3}$' ||
		fail "GitHub's answer holds no advisory id. $again"
	printf '\nThe draft is there. Put this in the entry %s in release/security.json:\n  "advisory": "%s",\n' "$id" "$new"
	exit
fi

api "$advisories/$ghsa" >"$tmp/github.json" || fail "GitHub gave no advisory $ghsa"

if [ "$cmd" = draft ]; then
	todo draft
	if [ "$todo" = nothing ]; then
		echo "The draft $ghsa already says what the entry says. Nothing was sent."
		exit
	fi
	entry request >"$tmp/request.json"
	confirm "the draft $ghsa, which stays private"
	api --method PATCH "$advisories/$ghsa" --input "$tmp/request.json" >/dev/null ||
		fail "GitHub did not confirm the change. Run this again"
	printf '\nThe draft %s has the new text.\n' "$ghsa"
	exit
fi

# Every release with the fix must be there for everyone before the advisory is.
mkdir "$tmp/releases"
entry fixed >"$tmp/fixed"
while read -r tag; do
	api "repos/$repo/releases/tags/$tag" >"$tmp/releases/$tag.json" </dev/null ||
		fail "GitHub gave no published release $tag, which carries the fix"
	gh release download "$tag" --repo "github.com/$repo" --pattern security-notice.json --dir "$tmp/releases/$tag" </dev/null ||
		fail "the release $tag gave no security-notice.json"
done <"$tmp/fixed"

# An entry corrected after the fix stands only in a later release's notice.
api --paginate "repos/$repo/releases?per_page=100" >"$tmp/releases/releases.json" || fail "GitHub gave no list of releases"
compare lists >"$tmp/newest"
while read -r tag; do
	gh release download "$tag" --repo "github.com/$repo" --pattern security-notice.json --dir "$tmp/releases/$tag" </dev/null ||
		fail "the release $tag gave no security-notice.json"
done <"$tmp/newest"

if [ "$cmd" = check ]; then
	compare check
	exit
fi

todo publish
case "$todo" in
nothing)
	echo "The advisory $ghsa is published and says what the entry says. Nothing was sent."
	exit
	;;
publish)
	entry publish >"$tmp/request.json"
	confirm "$ghsa, published: everyone can read it"
	;;
update)
	entry request >"$tmp/request.json"
	confirm "$ghsa, which is already published, gets this text"
	;;
*) fail "unexpected: $todo" ;;
esac
api --method PATCH "$advisories/$ghsa" --input "$tmp/request.json" >/dev/null ||
	fail "GitHub did not confirm it. Run this again: it sends nothing if GitHub has it after all"
printf '\nPublished: https://github.com/%s/security/advisories/%s\nNow run: sh scripts/advisory.sh check %s\n' "$repo" "$ghsa" "$id"
