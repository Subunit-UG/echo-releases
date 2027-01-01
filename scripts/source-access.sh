# shellcheck shell=bash
# Read access to the private source for the Git commands between open and close. Source this file, then:
#   source_access_open; git … "https://github.com/$SOURCE_REPO.git"; source_access_close
# SOURCE_SEALED_TOKEN + SOURCE_HANDOVER_KEY: app token for exactly this source, issued and sealed by source-access.yml for this
#   run. Closing revokes it and stops the job if that is not confirmed, so no private code ever runs next to a valid token.
# SOURCE_READ_TOKEN: only in jobs that issue the token themselves and never run private code; there the issuing step revokes it.
# The token is used over HTTPS from the environment of Git and is never written to disk, a command line or the log.

SOURCE_ACCESS_COMPONENT=echo-app
SOURCE_ACCESS_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_access_token=''
source_access_sealed=false

# The header goes to curl on stdin, so the token never appears in a process list.
source_access_revoke() {
  printf 'header = "Authorization: Bearer %s"\n' "$source_access_token" \
    | curl -sS --max-time 20 -o /dev/null -w '%{http_code}' -K - -X DELETE \
        -H 'Accept: application/vnd.github+json' https://api.github.com/installation/token 2>/dev/null || true
}

source_access_forget() {
  unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 GIT_CONFIG_KEY_1 GIT_CONFIG_VALUE_1 GIT_CONFIG_KEY_2 GIT_CONFIG_VALUE_2
  unset GIT_CONFIG_KEY_3 GIT_CONFIG_VALUE_3
  unset GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL GIT_TERMINAL_PROMPT
}

# shellcheck disable=SC2329 # invoked by trap
source_access_abort() {
  if [ "$source_access_sealed" = true ] && [ -n "$source_access_token" ]; then
    source_access_revoke >/dev/null
  fi
  source_access_token=''
}

source_access_open() {
  set +x
  trap source_access_abort EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if [ -n "${SOURCE_SEALED_TOKEN:-}" ]; then
    source_access_token=$(node "$SOURCE_ACCESS_DIR/source-token.mjs" open "$SOURCE_ACCESS_COMPONENT") || exit 65
    source_access_sealed=true
  else
    source_access_token=${SOURCE_READ_TOKEN:-}
  fi
  unset SOURCE_SEALED_TOKEN SOURCE_HANDOVER_KEY SOURCE_READ_TOKEN
  if ! [[ $source_access_token =~ ^ghs_[A-Za-z0-9._-]+$ ]] || [ "${#source_access_token}" -lt 20 ] || [ "${#source_access_token}" -gt 1024 ]; then
    echo "::error title=Private source unavailable::read access is missing or has an unexpected form." >&2
    exit 65
  fi
  # Only this shell and its children see the header; no global or system Git configuration, no credential helper, no prompt.
  # extraheader is a list: the empty first value drops a header that actions/checkout left in .git/config. Two Authorization
  # headers in one request are refused.
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=4
  export GIT_CONFIG_KEY_0=http.https://github.com/.extraheader GIT_CONFIG_VALUE_0=''
  export GIT_CONFIG_KEY_1=http.https://github.com/.extraheader
  GIT_CONFIG_VALUE_1="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$source_access_token" | base64 | tr -d '\r\n')"
  export GIT_CONFIG_VALUE_1
  export GIT_CONFIG_KEY_2=credential.helper GIT_CONFIG_VALUE_2=''
  export GIT_CONFIG_KEY_3=http.followRedirects GIT_CONFIG_VALUE_3=false
}

source_access_close() {
  source_access_forget
  if [ "$source_access_sealed" = true ] && [ "$(source_access_revoke)" != 204 ]; then
    echo "::error title=Read token still valid::the read token could not be revoked before private code runs." >&2
    exit 69
  fi
  source_access_token=''
  trap - EXIT HUP INT TERM
}
