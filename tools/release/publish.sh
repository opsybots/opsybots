#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Break-glass release (customer-edition release engineering spec 4.4): what release.yml does, run by
# hand as the SSO admin role when the workflow cannot. The organization SCP admits that role to sign
# with the release profiles for exactly this; the alarm emails every signing call it makes, and the
# audit fails those jobs until a reviewed pull request adds them to
# tools/release/signing-exceptions.json with the reason. Records it writes carry no runId.
#
#   tools/release/publish.sh        (from a clean, dedicated clone at the release commit)
#
# Runs preflight with every rule enforced, both builds in the pinned images, every region's publish
# leg, then the public check. Tagging, the mirror and the exception PR stay manual (the runbook).
#
# The builds run in a separate clone of the release commit, never in this checkout: a build container
# runs as root and writes its output into its tree, and this script goes on to run credentialed code
# (publish.py, verify_public.py) from this checkout, so nothing a container wrote may be in it. This
# checkout's own dist/ is never written. If a region's publish leg fails, the script says which
# regions finished and prints the command that resumes each of the others.
set -euo pipefail

repo="$(git rev-parse --show-toplevel)"
cd "${repo}"
if [ -n "$(git status --porcelain)" ]; then
  echo "publish.sh: the checkout is not clean; use a dedicated clone at the release commit" >&2
  exit 1
fi
# The operator's SSO admin profile is a setting in the private identity file, never a name in this
# script. Read on its own line so a failure stops the script (set -e) before any aws call.
profile="$(python3 tools/release/repo_identity.py operator-profile)"
arn="$(aws sts get-caller-identity --profile "${profile}" --query Arn --output text)"
case "${arn}" in
  *assumed-role/AWSReservedSSO_AdministratorAccess_*) ;;
  *) echo "publish.sh: run as the SSO admin role (profile ${profile}), not ${arn}" >&2; exit 1 ;;
esac

work="$(mktemp -d)"
echo "work dir (kept for the record of this break-glass run; a temporary directory can be purged after a few days, so copy it somewhere safe): ${work}"
# python.org's Python on the Mac has no CA bundle, and preflight, the public check and the audit
# all call HTTPS.
if [ -z "${SSL_CERT_FILE:-}" ] && [ -f /etc/ssl/cert.pem ]; then
  export SSL_CERT_FILE=/etc/ssl/cert.pem
fi
branch="$(git rev-parse --abbrev-ref HEAD)"
if [ "${branch}" = "HEAD" ]; then
  echo "publish.sh: check out the release branch (main or release/X.Y), not a detached commit: R1 reads the branch" >&2
  exit 1
fi
sha="$(git rev-parse HEAD)"
GITHUB_REPOSITORY="$(python3 tools/release/repo_identity.py repository)"
export GITHUB_REPOSITORY
export GITHUB_REF="refs/heads/${branch}"
export GITHUB_SHA="${sha}"
GITHUB_ACTOR_ID="$(python3 tools/release/repo_identity.py releaser-id)"
export GITHUB_ACTOR_ID
GH_TOKEN="$(gh auth token)"
export GH_TOKEN
GITHUB_OUTPUT="${work}/outputs" GITHUB_STEP_SUMMARY="${work}/summary.md" python3 tools/release/preflight.py
sed -n 's/^outputs_json=//p' "${work}/outputs" >"${work}/preflight.json"
version="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "${work}/preflight.json")"
released_at="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["released_at"])' "${work}/preflight.json")"
regions="$(python3 -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["regions"]))' "${work}/preflight.json")"

src="${work}/build-src"
git clone --quiet --no-local "${repo}" "${src}"
git -C "${src}" checkout --quiet "${sha}"
(
  cd "${src}"
  RELEASED_AT="${released_at}" bash tools/release/build.sh agents "${version}" dist/release/agents
  RELEASED_AT="${released_at}" bash tools/release/build.sh dashboard "${version}" dist/release/dashboard
)
agents_dir="${src}/dist/release/agents"
dashboard_dir="${src}/dist/release/dashboard"
agents_digest="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${agents_dir}/build-manifest.json")"
dashboard_digest="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${dashboard_dir}/build-manifest.json")"

done_regions=""
current_region=""
resume_command() {
  printf '  python3 tools/release/publish.py --region %s --preflight %s --agents-dir %s --agents-digest %s --dashboard-dir %s --dashboard-digest %s --profile %s\n' \
    "$1" "${work}/preflight.json" "${agents_dir}" "${agents_digest}" "${dashboard_dir}" "${dashboard_digest}" "${profile}"
}
# Runs when a command fails. Outside the publish loop it says nothing (set -e ends the script anyway).
on_publish_error() {
  status=$?
  [ -n "${current_region}" ] || return 0
  failed_region="${current_region}"
  current_region=""
  remaining=""
  seen=""
  for r in ${regions}; do
    if [ "${r}" = "${failed_region}" ]; then
      seen=1
    elif [ -n "${seen}" ]; then
      remaining="${remaining} ${r}"
    fi
  done
  finished="${done_regions# }"
  [ -n "${finished}" ] || finished="none"
  left="${remaining# }"
  [ -n "${left}" ] || left="none"
  {
    echo ""
    echo "publish.sh: the publish leg for ${failed_region} failed (exit ${status})."
    echo "  finished:  ${finished}"
    echo "  failed:    ${failed_region}"
    echo "  remaining: ${left}"
    echo "Fix the cause, then resume from this checkout, once for each region that has not finished:"
    echo "  cd ${repo}"
    for r in ${failed_region}${remaining}; do
      resume_command "${r}"
    done
    echo "${work} holds the builds and preflight.json those commands read: copy it for the record before it is purged."
  } >&2
}
trap on_publish_error ERR
for region in ${regions}; do
  current_region="${region}"
  python3 tools/release/publish.py --region "${region}" --preflight "${work}/preflight.json" \
    --agents-dir "${agents_dir}" --agents-digest "${agents_digest}" \
    --dashboard-dir "${dashboard_dir}" --dashboard-digest "${dashboard_digest}" --profile "${profile}"
  done_regions="${done_regions} ${region}"
done
current_region=""
trap - ERR
python3 tools/release/verify_public.py --version "${version}"
cat <<NEXT

${version} is published. Still to do by hand (the release runbook, "Break-glass"):
  1. tag it:            git tag -a ${version} -m ${version} && git push origin ${version}
  2. list its jobs:     GITHUB_REPOSITORY=${GITHUB_REPOSITORY} GH_TOKEN="\$(gh auth token)" SSL_CERT_FILE=/etc/ssl/cert.pem python3 tools/release/audit_signing.py --profile ${profile}
  3. a pull request adding each listed job to tools/release/signing-exceptions.json, with the reason
NEXT
