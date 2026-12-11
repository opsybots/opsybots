#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Rebuild a published release and compare it with its record (customer-edition release engineering
# spec 4.8): the agent, jobs and function zips byte for byte against the record's unsignedSha256,
# and the web zip with compare_web.py against the published unsigned web.zip. Before v1.0.0 the
# dashboard's record and artifacts are in the private release bucket, read with --profile <profile>
# (the operator's SSO admin profile; required for a v0.x version of a clone that holds the dashboard's
# source); from v1.0.0 they are in the public one and --profile is not used.
#
#   tools/release/reproduce.sh vX.Y.Z [--profile <profile>]
#
# Builds in a fresh clone at the tag, in the same pinned images, at /build. Leaves the clone in place
# and prints its path: remove it yourself once you have read the result. The verdict is
# tools/release/reproduce_check.py's, run from THIS checkout: it fails when a record is for another
# commit, when an artifact the tag's layout names is missing from its record, on an unknown kind, and
# when nothing was compared. Templates and the web assets are listed as skipped. A tag of the public
# mirror works the same: its commit names the private release commit it was exported from, and the
# records are matched against that one.
#
# A clone of the public repository holds no tools/dashboard (the dashboard's source is not published),
# so the agents and the template functions are rebuilt and compared, the dashboard is not built, and
# the dashboard's artifacts a record lists are skipped with that reason. There is then no private
# record to read, so --profile is not used. The tag's own tree decides this, after the checkout.
set -euo pipefail

usage() {
  echo "usage: reproduce.sh vX.Y.Z [--profile <aws profile>]" >&2
  exit 2
}

[ $# -ge 1 ] || usage
version="$1"
profile=""
case $# in
  1) ;;
  3)
    [ "$2" = "--profile" ] && [ -n "$3" ] || usage
    profile="$3"
    ;;
  *) usage ;;
esac
version_re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if ! [[ ${version} =~ ${version_re} ]]; then
  echo "reproduce.sh: ${version} is not a canonical version (vX.Y.Z, no suffix, no leading zeros)" >&2
  exit 2
fi

# python.org's Python on the Mac has no CA bundle, and the check downloads over HTTPS.
if [ -z "${SSL_CERT_FILE:-}" ] && [ -f /etc/ssl/cert.pem ]; then
  export SSL_CERT_FILE=/etc/ssl/cert.pem
fi
repo="$(git rev-parse --show-toplevel)"
check="${repo}/tools/release/reproduce_check.py"
tmp="$(mktemp -d)"
echo "clone: ${tmp}/src"
git clone --quiet --no-local "${repo}" "${tmp}/src"
git -C "${tmp}/src" checkout --quiet "${version}"
# Whether the tag's tree holds the dashboard's source decides what is rebuilt and which records are
# read: the private repository does, a clone of the public one does not. Before v1.0.0 the dashboard's
# record and unsigned web.zip are private, so a tree that has the source needs the operator's profile.
dashboard_source=""
private_dashboard=""
if [ -d "${tmp}/src/tools/dashboard" ]; then
  dashboard_source=1
  case "${version}" in
    v0.*)
      private_dashboard=1
      if [ -z "${profile}" ]; then
        echo "reproduce.sh: before v1.0.0 the dashboard's record and unsigned web.zip are private; pass --profile <profile>, the operator's SSO admin profile" >&2
        exit 2
      fi
      ;;
  esac
elif [ -n "${profile}" ]; then
  echo "note: --profile is not used: this clone holds no tools/dashboard, so there is no private record to read"
fi
commit="$(git -C "${tmp}/src" rev-parse "${version}^{commit}")"
# A clone of the public repository: its tag is the mirror's commit, which names the private release
# commit it was exported from (customer-edition G spec 4.8). The release records name that one.
source_commit="$(git -C "${tmp}/src" log -1 --format='%(trailers:key=Source-Commit,valueonly)' "${commit}" | tr -d '[:space:]')"
if [ -n "${source_commit}" ]; then
  # The digits are spelled out: a range like a-f follows the locale's collation order on some systems.
  commit_re='^[0123456789abcdef]{40}$'
  if ! [[ ${source_commit} =~ ${commit_re} ]]; then
    printf 'reproduce.sh: the Source-Commit trailer of %s is not a 40-hex commit sha: %q\n' "${commit}" "${source_commit:0:80}" >&2
    exit 1
  fi
  echo "public mirror commit ${commit} was exported from ${source_commit}"
  commit="${source_commit}"
fi
base="https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com"
curl -fsS "${base}/releases/${version}.json" -o "${tmp}/record.json"
if [ -n "${private_dashboard}" ]; then
  aws s3 cp --only-show-errors --profile "${profile}" \
    "s3://release-signing-opsybots-private-releases/releases/${version}.json" "${tmp}/private-record.json"
  python3 "${check}" records --version "${version}" --commit "${commit}" \
    --record "${tmp}/record.json" --record "${tmp}/private-record.json"
else
  python3 "${check}" records --version "${version}" --commit "${commit}" --record "${tmp}/record.json"
fi
released_at="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["releasedAt"])' "${tmp}/record.json")"
(
  cd "${tmp}/src"
  RELEASED_AT="${released_at}" bash tools/release/build.sh agents "${version}" dist/release/agents
  if [ -n "${dashboard_source}" ]; then
    RELEASED_AT="${released_at}" bash tools/release/build.sh dashboard "${version}" dist/release/dashboard
  fi
)
if [ -n "${private_dashboard}" ]; then
  aws s3 cp --only-show-errors --profile "${profile}" \
    "s3://release-signing-opsybots-private-releases/dashboard/${version}/web.unsigned.zip" "${tmp}/published-web.zip"
  python3 "${check}" compare --version "${version}" --commit "${commit}" --clone "${tmp}/src" --base-url "${base}" \
    --published-web "${tmp}/published-web.zip" \
    --record "${tmp}/record.json" --record "${tmp}/private-record.json"
else
  python3 "${check}" compare --version "${version}" --commit "${commit}" --clone "${tmp}/src" --base-url "${base}" \
    --record "${tmp}/record.json"
fi
