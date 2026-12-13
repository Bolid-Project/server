#!/usr/bin/env bash
# Creates the `alice` and `bob` test accounts on a Community Solid Server used
# as the identity provider, and prints the client-credential lines the
# Conformance Test Harness expects in its env file.
#
# Usage: create-users.sh <css-base-url>
# Needs: curl, jq. Ported from CSS's test/deploy/createAccountCredentials.ts.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <css-base-url>" >&2
  exit 2
fi
base="${1%/}"

# post <url> <authorization or empty> [json body]
post() {
  local url=$1 auth=$2 body=${3:-}
  local args=(-sS --fail-with-body -X POST "$url")
  [[ -n $auth ]] && args+=(-H "authorization: $auth")
  [[ -n $body ]] && args+=(-H 'content-type: application/json' --data "$body")
  curl "${args[@]}"
}

get() {
  local url=$1 auth=${2:-}
  local args=(-sS --fail-with-body "$url")
  [[ -n $auth ]] && args+=(-H "authorization: $auth")
  curl "${args[@]}"
}

create_user() {
  local name=$1 email=$2 password=$3
  local controls token auth webid creds

  controls=$(get "$base/.account/")
  token=$(post "$(jq -r .controls.account.create <<<"$controls")" "" | jq -r .authorization)
  auth="CSS-Account-Token $token"

  controls=$(get "$base/.account/" "$auth")
  post "$(jq -r .controls.password.create <<<"$controls")" "$auth" \
    "$(jq -n --arg e "$email" --arg p "$password" '{email: $e, password: $p}')" >/dev/null
  webid=$(post "$(jq -r .controls.account.pod <<<"$controls")" "$auth" \
    "$(jq -n --arg n "$name" '{name: $n}')" | jq -r .webId)
  creds=$(post "$(jq -r .controls.account.clientCredentials <<<"$controls")" "$auth" \
    "$(jq -n --arg w "$webid" '{name: "cth", webId: $w}')")

  local upper=${name^^}
  echo "USERS_${upper}_WEBID=$webid"
  echo "USERS_${upper}_CLIENTID=$(jq -r .id <<<"$creds")"
  echo "USERS_${upper}_CLIENTSECRET=$(jq -r .secret <<<"$creds")"
}

create_user alice alice@example.com alice-secret
create_user bob bob@example.com bob-secret
