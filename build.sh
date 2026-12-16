#!/bin/sh
# Cross-platform build; equivalent of `make build`.
#   sh build.sh       regenerate the UI (templ, CSS), then build
#   sh build.sh gen   regenerate the UI only
set -e
export CGO_ENABLED=0

UI=internal/ui

# The Windows program's icon and file properties, there only while it is built
# (below). One that a killed build left would go into any later build.
res=cmd/sheerglass/rsrc_windows_amd64.syso
rm -f "$res"

# sha256 of stdin or of the named files; sha256sum, else shasum -a 256 (macOS).
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$@"
	else
		shasum -a 256 "$@"
	fi
}

# The pinned Tailwind standalone binary for this host, downloaded once into
# the user cache and verified against tailwind.sha256 before every run.
tailwind() {
	version=$(tr -d ' \r\n' <"$UI/tools/tailwind.version")
	case "$(uname -s)" in
	Linux) os=linux ;;
	Darwin) os=macos ;;
	MINGW* | MSYS* | CYGWIN*) os=windows ;;
	*) echo "build.sh: no pinned Tailwind for $(uname -s)" >&2; exit 1 ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch=x64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) echo "build.sh: no pinned Tailwind for $(uname -m)" >&2; exit 1 ;;
	esac
	exe=tailwindcss-$os-$arch
	[ "$os" = windows ] && exe=$exe.exe
	want=$(grep "  $exe\$" "$UI/tools/tailwind.sha256" | cut -d' ' -f1 || true)
	if [ -z "$want" ]; then
		echo "build.sh: no checksum for $exe in $UI/tools/tailwind.sha256" >&2
		exit 1
	fi
	dir=${XDG_CACHE_HOME:-$HOME/.cache}/sheerglass/tailwind-$version
	mkdir -p "$dir"
	# verify FILE: does FILE (in $dir) match the pinned sha256 of $exe?
	verify() { (cd "$dir" && echo "$want  $1" | sha256 -c - >/dev/null 2>&1); }
	if [ ! -f "$dir/$exe" ]; then
		echo "build.sh: downloading Tailwind $version ($exe)" >&2
		rm -f "$dir/$exe.part"
		curl -fsSL -o "$dir/$exe.part" \
			"https://github.com/tailwindlabs/tailwindcss/releases/download/$version/$exe"
		# Renamed to its final name only after it verifies.
		if ! verify "$exe.part"; then
			rm -f "$dir/$exe.part"
			echo "build.sh: downloaded $exe does not match its pinned sha256 in $UI/tools/tailwind.sha256; discarded it, refusing to run it" >&2
			exit 1
		fi
		mv "$dir/$exe.part" "$dir/$exe"
	fi
	# Re-verified on every run: the cache is outside the repository.
	if ! verify "$exe"; then
		echo "build.sh: $dir/$exe does not match its pinned sha256; refusing to run it (delete it to download again)" >&2
		exit 1
	fi
	chmod +x "$dir/$exe"
	TAILWIND=$dir/$exe
}

# The files that determine app.css, relative to internal/ui and sorted; the
# hash is over "== <path>\n" and the bytes of each. TestCSSFresh mirrors it.
css_inputs_hash() {
	(
		cd "$UI"
		{
			echo assets/app.js
			echo styles/input.css
			echo tools/tailwind.version
			find . -type f -name '*.templ' | sed 's|^\./||'
		} | LC_ALL=C sort | while IFS= read -r f; do
			printf '== %s\n' "$f"
			cat "$f"
		done | sha256 | cut -d' ' -f1
	)
}

gen() {
	go tool templ generate -path "$UI"
	tailwind
	"$TAILWIND" -i "$UI/styles/input.css" -o "$UI/assets/app.css" --minify
	inputs=$(css_inputs_hash)
	css=$(sha256 "$UI/assets/app.css" | cut -d' ' -f1)
	printf 'inputs %s\napp.css %s\n' "$inputs" "$css" >"$UI/assets/app.css.inputs"
}

gen
[ "$1" = gen ] && exit 0

# The version stamped into every binary (main.version), from the newest
# release tag (vMAJOR.MINOR.PATCH, see docs/releasing.md): the tag itself on
# a clean checkout of it; otherwise the tag with build metadata, which semver
# orders equal to the tag: v0.3.0+4.gabc1234 (4 commits after v0.3.0), and
# ".dirty" with uncommitted changes. Without any tag: v0.0.0+g<commit>.
version=$(sh scripts/version.sh)

# -s -w leaves out the symbol table and DWARF debug data: about a third of
# each binary. Panics still print file and line (that table stays), and
# `go version -m` still reads the build info.
build() { # os arch cmd outname
	mkdir -p "bin/$1-$2"
	GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w -X main.version=$version" -o "bin/$1-$2/$4" "./cmd/$3"
}
for arch in amd64 arm64; do
	build linux $arch sheerglassd sheerglassd
	build linux $arch sheerglass-agent sheerglass-agent
	build linux $arch sheerglass sheerglass
done
# The Windows program's icon and file properties (tools/winres). `go build`
# links a .syso it finds beside the source, so it is there for this build
# alone: left behind, it would give a later build an old version.
trap 'rm -f "$res"' EXIT
trap 'exit 1' HUP INT TERM
go run ./tools/winres -version "$version" -out "$res"
build windows amd64 sheerglass sheerglass.exe
rm -f "$res"
# The CLI for macOS too.
for arch in amd64 arm64; do
	build darwin $arch sheerglass sheerglass
done
