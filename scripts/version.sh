#!/bin/sh
# Prints the version build.sh stamps into the binaries (see build.sh).
set -eu
if desc=$(git describe --tags --match 'v[0-9]*.[0-9]*.[0-9]*' --long --dirty 2>/dev/null); then
	dirty=
	case $desc in *-dirty) dirty=.dirty desc=${desc%-dirty} ;; esac
	hash=${desc##*-g}
	rest=${desc%-g*}
	n=${rest##*-}
	tag=${rest%-*}
	if [ "$n" = 0 ] && [ -z "$dirty" ]; then
		echo "$tag"
	else
		echo "$tag+$n.g$hash$dirty"
	fi
else
	echo "v0.0.0+g$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
fi
