#!/usr/bin/env bash
# Runs the Solid Conformance Test Harness (CTH) against a running Bolid server.
#
# A Community Solid Server container acts as the identity provider: it hosts
# the `alice` and `bob` WebIDs and issues their tokens. Bolid is the server
# under test. Results land in $REPORTS_DIR (report.ttl, report.html).
#
# Usage: conformance/run.sh
# Environment:
#   BOLID_URL      server under test        (default http://localhost:3000)
#   IDP_PORT       port for the IdP          (default 3001)
#   REPORTS_DIR    where reports are written (default ./reports)
#   CTH_IMAGE      harness image             (default solidproject/conformance-test-harness:latest)
#   CSS_IMAGE      IdP image                 (default solidproject/community-server:7)
#   CTH_CONFIG_DIR optional dir mounted as the harness's /app/config
#   SPECS_DIR      optional dir mounted at /specs (for offline spec mappings)
#
# Exit status is 0 when the harness ran, whether or not tests passed; judge
# results with `bolid-spec check`. Non-zero means the rig itself broke.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bolid_url=${BOLID_URL:-http://localhost:3000}
idp_port=${IDP_PORT:-3001}
idp_url="http://localhost:$idp_port/"
reports=${REPORTS_DIR:-$PWD/reports}
cth_image=${CTH_IMAGE:-solidproject/conformance-test-harness:latest}
css_image=${CSS_IMAGE:-solidproject/community-server:7}
idp_name=bolid-cth-idp

cleanup() { docker rm -f "$idp_name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

echo "Starting identity provider on $idp_url"
docker run -d --name "$idp_name" --network host "$css_image" -p "$idp_port" -b "$idp_url" >/dev/null
curl -sf -o /dev/null --retry 60 --retry-connrefused --retry-delay 1 --retry-all-errors "${idp_url}.account/"

echo "Checking server under test at $bolid_url"
# Any HTTP answer will do: the root is not public.
curl -s -o /dev/null --retry 30 --retry-connrefused --retry-delay 1 "$bolid_url/"

# The harness expects the test container to exist and alice to have Control
# over it. Start Bolid with --owner "${idp_url}alice/profile/card#me" and
# create the container in its storage first (mkdir <storage-root>/test), as
# CI does. An anonymous HEAD only tells us the container is not public.
status=$(curl -s -o /dev/null -w '%{http_code}' -I "$bolid_url/test/")
case $status in
  200|401|403) ;;
  404) curl -sSf -o /dev/null -X PUT -H 'Content-Type: text/turtle' "$bolid_url/test/" ;;
  *) echo "unexpected status $status for $bolid_url/test/" >&2; exit 1 ;;
esac

env_file=$(mktemp)
trap 'cleanup; rm -f "$env_file"' EXIT
{
  echo "SOLID_IDENTITY_PROVIDER=$idp_url"
  echo "RESOURCE_SERVER_ROOT=$bolid_url"
  echo "TEST_CONTAINER=/test/"
  echo "MAXTHREADS=1"
  "$here/create-users.sh" "$idp_url"
} > "$env_file"

mkdir -p "$reports"
chmod 777 "$reports" # the harness writes as a non-root user

mounts=(-v "$reports:/reports" -v "$here:/bolid:ro")
[[ -n ${CTH_CONFIG_DIR:-} ]] && mounts+=(-v "$CTH_CONFIG_DIR:/app/config:ro")
[[ -n ${SPECS_DIR:-} ]] && mounts+=(-v "$SPECS_DIR:/specs:ro")

echo "Running the conformance test harness"
set +e
docker run --rm --network host "${mounts[@]}" --env-file "$env_file" "$cth_image" \
  --subjects=/bolid/test-subjects.ttl \
  --target=https://github.com/Bolid-Project/server#bolid \
  --output=/reports 2>&1 | tee "$reports/harness.log"
status=${PIPESTATUS[0]}
set -e

if [[ -f $reports/report.ttl ]]; then
  echo "Harness finished (exit $status); report at $reports/report.ttl"
else
  echo "Harness produced no report (exit $status). Last error:"
  grep -E 'ERROR|Exception' "$reports/harness.log" | tail -3 || true
fi
