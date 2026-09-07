#!/bin/sh
set -ex
# This file is in the public domain.
# Determines the current version of our code.
# Shared between various jobs.

# "Unshallow" the revision being built without fetching submodules.
# A commit ID also works when HEAD is detached or has an annotated tag.
REVISION=$(git rev-parse HEAD)
git fetch --no-recurse-submodules --tags --depth=1000 origin "${REVISION}"
RECENT_VERSION_TAG=$(git describe --tags --match 'v*.*.*' --abbrev=0 HEAD || exit 1)
# Development releases must sort before the final release in Debian,
# while matching dependency versions such as 0.28.1~dev4.
DEBIAN_VERSION=$(printf '%s\n' "${RECENT_VERSION_TAG#v}" | sed 's/-dev\./~dev/')
commits="$(git rev-list "${RECENT_VERSION_TAG}..HEAD" --count)"
if [ "${commits}" = "0" ]; then
	printf '%s\n' "${DEBIAN_VERSION}"
else
	printf '%s-%s-%s\n' "${DEBIAN_VERSION}" "${commits}" "$(git rev-parse --short=8 HEAD)"
fi
