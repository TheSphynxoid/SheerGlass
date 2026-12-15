#!/usr/bin/env bash
# deploy.sh <cli>: the Action's Deploy step. It runs
#   <cli> deploy --oidc --server … --org … --app … [--image …]… [--spec …] --timeout …
# from the step's env: SG_SERVER, SG_ORG, SG_APP, SG_SPEC, SG_TIMEOUT, and
# SG_IMAGES, the images input: one service=ref a line, each line trimmed
# of surrounding blanks, blank lines and lines starting with # skipped.
# Every value reaches the CLI as one argument, never as shell text.
set -euo pipefail

cli=${1:?usage: deploy.sh <cli>}
args=(deploy --oidc --server "${SG_SERVER:-}" --org "${SG_ORG:-}" --app "${SG_APP:-}")
while IFS= read -r line || [ -n "$line" ]; do
	line="${line#"${line%%[![:space:]]*}"}"
	line="${line%"${line##*[![:space:]]}"}"
	if [ -z "$line" ] || [ "${line:0:1}" = "#" ]; then
		continue
	fi
	args+=(--image "$line")
done <<<"${SG_IMAGES:-}"
if [ -n "${SG_SPEC:-}" ]; then
	args+=(--spec "$SG_SPEC")
fi
args+=(--timeout "${SG_TIMEOUT:-10m}")
exec "$cli" "${args[@]}"
