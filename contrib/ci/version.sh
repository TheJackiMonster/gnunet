#!/bin/sh
# This file is in the public domain.
# Print the Debian CI version; diagnostics go to stderr.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$script_dir/debian-version.py" "$@"
