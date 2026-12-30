#!/usr/bin/env bash
# Can this app token read exactly one private source repository, and nothing else? Prints PASS or FAIL only.
#   probe-source-access.sh <repository>     token in SOURCE_READ_TOKEN
# Exit: 0 readable, scope exact · 1 not readable or scope too wide · 64 call or allowlist · 65 token missing.
set -euo pipefail
set +x

repository=${1:-}
if [ "$#" -ne 1 ] || [ "$repository" != echo-app ]; then
  echo "repository is not allowlisted" >&2
  exit 64
fi
token=${SOURCE_READ_TOKEN:-}
unset SOURCE_READ_TOKEN
if [ -z "$token" ]; then
  echo "::error title=Read access missing::No token for $repository."
  exit 65
fi

# The header goes to curl on stdin, so the token never appears in a process list.
ask() {
  printf 'header = "Authorization: Bearer %s"\n' "$token" \
    | curl -sS --max-time 20 -K - -H 'Accept: application/vnd.github+json' "$@" 2>/dev/null || true
}
# shellcheck disable=SC2016 # JavaScript, not shell
scope=$(ask 'https://api.github.com/installation/repositories?per_page=100' | node -e '
let s = "";
process.stdin.on("data", (d) => { s += d; }).on("end", () => {
  try {
    const d = JSON.parse(s);
    console.log(`${d.total_count}:${d.repositories.map((r) => r.name).join(",")}`);
  } catch { console.log("?"); }
});')
status=$(ask -o /dev/null -w '%{http_code}' "https://api.github.com/repos/Subunit-UG/$repository/commits?per_page=1")
ask -o /dev/null -X DELETE https://api.github.com/installation/token
if [ "$scope" = "1:$repository" ] && [ "$status" = 200 ]; then
  echo "PASS source-access $repository"
  exit 0
fi
echo "::error title=Read access broken::$repository is not readable or the token reaches too far."
exit 1
