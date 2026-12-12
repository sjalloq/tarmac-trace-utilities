#!/usr/bin/env bash
# Rebuild the 'integration' branch from scratch: upstream main plus a
# merge of each topic branch listed below, in order.
#
# Run it from anywhere inside the repo. It works in a temporary
# worktree, so your checkout is left alone. The 'integration' branch
# is only moved once every merge has worked.
#
#   local/rebuild-integration.sh            # rebuild
#   local/rebuild-integration.sh --test     # rebuild, then build and run ctest
#
# When upstream takes a fix, delete its line from BRANCHES.
#
# This script lives on the 'fork/tooling' branch, which is itself in
# the list, so it is always present on 'integration'. On any other
# branch, check out the file first:
#
#   git restore --source fork/tooling local/rebuild-integration.sh

set -euo pipefail

BASE=main
TARGET=integration
BRANCHES=(
    fork/tooling
    fix/index-discard-enclosed-calls
    fix/index-open-calls
    feature/disass-panel
    feature/export
)

run_tests=0
[[ "${1:-}" == "--test" ]] && run_tests=1

repo=$(git rev-parse --show-toplevel)
work=$(mktemp -d "${TMPDIR:-/tmp}/integration.XXXXXX")
cleanup() { git -C "$repo" worktree remove --force "$work" 2>/dev/null || true; }
trap cleanup EXIT

git -C "$repo" worktree add --quiet --detach "$work" "$BASE"
cd "$work"

for b in "${BRANCHES[@]}"; do
    # rerere replays conflict resolutions recorded on earlier runs.
    if ! git -c rerere.enabled=true -c rerere.autoupdate=true \
            merge --quiet --no-ff -m "Merge branch '$b' into $TARGET" "$b"; then
        if [[ -n "$(git diff --name-only --diff-filter=U)" ]]; then
            echo "error: merging '$b' has conflicts that need resolving by hand:" >&2
            git diff --name-only --diff-filter=U >&2
            echo "'$TARGET' was not changed." >&2
            exit 1
        fi
        # Every conflict was resolved from a recorded resolution.
        git commit --quiet --no-edit
    fi
    echo "merged $b"
done

if (( run_tests )); then
    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release > /dev/null
    cmake --build build -j"$(nproc)" > /dev/null
    ctest --test-dir build -j"$(nproc)" | tail -n 3
fi

new=$(git rev-parse HEAD)
git -C "$repo" branch --force "$TARGET" "$new"
echo "$TARGET is now $(git rev-parse --short "$new")"
