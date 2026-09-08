#!/bin/sh
# This file is in the public domain.
# Compatibility entry point, also usable in generated job directories.
set -eu
repo_dir=$(git rev-parse --show-toplevel)
exec "$repo_dir/contrib/ci/version.sh" "$@"
