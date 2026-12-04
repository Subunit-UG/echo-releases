#!/usr/bin/env bash
# Refuses to build a release from a commit that is not part of the source
# repository's main line. Every release must be reachable from main, so main
# can never fall behind what users run.
#
# usage: require-source-on-main.sh GIT_DIR COMMIT MAIN_REF
#   GIT_DIR   repository that already holds MAIN_REF (commits only are enough)
#   COMMIT    exact 40-character source commit of the release
#   MAIN_REF  fetched ref of the source main line, e.g. refs/remotes/source/main
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "::error::usage: require-source-on-main.sh GIT_DIR COMMIT MAIN_REF" >&2
  exit 2
fi

git_dir="$1"
commit="$2"
main_ref="$3"

if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "::error::source commit must be an exact 40-character SHA" >&2
  exit 1
fi

main_commit=$(git -C "$git_dir" rev-parse --verify --quiet "$main_ref^{commit}") || {
  echo "::error::source main line is not available" >&2
  exit 1
}

if [ "$commit" = "$main_commit" ]; then
  echo "source commit is the head of main"
  exit 0
fi

status=0
git -C "$git_dir" merge-base --is-ancestor "$commit" "$main_commit" 2>/dev/null || status=$?
case "$status" in
  0)
    echo "source commit is part of main"
    ;;
  1)
    echo "::error::source commit $commit is not part of main; merge it into main first" >&2
    exit 1
    ;;
  *)
    echo "::error::source commit $commit is unknown on main; merge it into main first" >&2
    exit 1
    ;;
esac
