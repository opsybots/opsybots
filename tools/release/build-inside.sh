#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# The build itself, inside build.sh's pinned container at /build. Never run on a laptop directly.
#
#   agents:    the nine unsigned zips (tools/build-artifacts/build_artifacts.py) with their .sha256,
#              .deps.txt, .dist-info.json and CycloneDX SBOM, and one zip per cloudformation/functions
#              directory with its SBOM
#   dashboard: web.zip and web-assets.zip from the API Gateway build, jobs.zip (the shared handler
#              list, drizzle/ and the static assets with their manifest), and their SBOMs; each of
#              the three zips carries THIRD-PARTY-NOTICES (notices.py)
#
# Then layout.py checks the output is exactly the expected file list and writes build-manifest.json,
# whose sha256 the build job reports and publish checks.
set -euo pipefail

target="$1" version="$2" out="$3"
[ "$(pwd)" = "/build" ] || { echo "build-inside.sh: runs at /build, inside build.sh's container" >&2; exit 2; }
: "${RELEASED_AT:?}"
work="$(mktemp -d)"
mkdir -p "${out}"

case "${target}" in
agents)
  python3 -m pip install --quiet --no-cache-dir --root-user-action=ignore --require-hashes \
    -r tools/release/images/uv-requirements.txt
  python3 tools/build-artifacts/build_artifacts.py
  for id in $(python3 tools/manifest/manifest.py ids); do
    for ext in zip zip.sha256 zip.deps.txt zip.dist-info.json; do
      cp "dist/artifacts/${id}.${ext}" "${out}/"
    done
    python3 tools/release/sbom.py agent --name "${id}" --version "${version}" --released-at "${RELEASED_AT}" \
      --dist-info "${out}/${id}.zip.dist-info.json" --uv-lock uv.lock --out "${out}/${id}.zip.cdx.json"
  done
  # The agents template's own functions (customer-edition E spec 4.5): Python standard library and
  # the runtime's boto3, zipped as they are with LICENSE. Built here rather than in the dashboard
  # target because they belong to the agents template and the canary runs only this target.
  for dir in cloudformation/functions/*/; do
    [ -d "${dir}" ] || continue
    name="$(basename "${dir}")"
    mkdir -p "${out}/functions"
    python3 tools/release/zipwriter.py "${dir}" "${out}/functions/${name}.zip" --extra=LICENSE=LICENSE
    python3 tools/release/sbom.py function --name "${name}" --version "${version}" --released-at "${RELEASED_AT}" \
      --out "${out}/functions/${name}.zip.cdx.json"
  done
  ;;
dashboard)
  if [ -n "${OPEN_NEXT_DEBUG:-}" ]; then
    echo "build-inside.sh: refusing to build with OPEN_NEXT_DEBUG set" >&2
    exit 1
  fi
  for d in tools/dashboard/node_modules tools/dashboard/.next tools/dashboard/.open-next; do
    if [ -e "${d}" ]; then
      echo "build-inside.sh: ${d} exists: the release builds from a clean checkout" >&2
      exit 1
    fi
  done
  # Next copies a real environment file into the build and OpenNext copies it into the server
  # function, so none may exist. The tracked *.example files are never loaded and stay.
  for f in tools/dashboard/.env*; do
    case "${f}" in
      *.example) continue ;;
    esac
    if [ -e "${f}" ]; then
      echo "build-inside.sh: ${f} exists: the release builds from a clean checkout" >&2
      exit 1
    fi
  done
  python3 --version  # the pack, the zip writer and the SBOMs need it (spec 4.8)
  corepack enable
  # pnpm's content store goes inside the container, not into the bind-mounted checkout.
  export npm_config_store_dir=/tmp/pnpm-store
  (cd tools/dashboard && pnpm install --frozen-lockfile)
  # The customer build's deployment id is the release tag with dots as hyphens (v0.36.0 becomes
  # v0-36-0): Next allows only letters, digits, hyphens and underscores in it, and this form can
  # never contain "ad".
  NEXT_DEPLOYMENT_ID="$(printf '%s' "${version}" | tr . -)"
  export NEXT_DEPLOYMENT_ID
  # The customer build pins the Server Actions key to one derived from the release tag (spec 4.8,
  # 9.1 R2), a documented Next input. It is no less secret than the random key it replaces, since
  # the zip is distributed either way, and each install's runtime key (E) takes precedence.
  NEXT_SERVER_ACTIONS_ENCRYPTION_KEY="$(node -e 'process.stdout.write(require("node:crypto").createHash("sha256").update("opsybots-server-actions-build-key:" + process.argv[1]).digest("base64"))' "${version}")"
  export NEXT_SERVER_ACTIONS_ENCRYPTION_KEY
  (cd tools/dashboard && pnpm build:lambda:api-gateway)
  (cd tools/dashboard && REQUIRE_OPENNEXT_BUNDLE=1 pnpm exec vitest run scripts/opennext-bundle.test.ts)
  # Every dashboard zip carries THIRD-PARTY-NOTICES (the Dashboard License's section 7), which
  # notices.py builds from the two package sets the SBOMs read: the web set, read here, and the
  # metafiles of the jobs bundles below. So both come before the first zip is written. The web set is
  # pnpm's production closure with each build tool compiled into the zips (sbom.py's
  # BUNDLED_BUILD_TOOLS, dev dependencies) and its subtree, read from the whole listing. That listing
  # names no package: pnpm's name filter lists the paths leading to a package, not what lies beneath it.
  (cd tools/dashboard && pnpm list --prod --depth Infinity --json) >"${work}/pnpm-list.json"
  (cd tools/dashboard && pnpm list --depth Infinity --json) >"${work}/pnpm-list-all.json"
  python3 tools/release/sbom.py web --version "${version}" --released-at "${RELEASED_AT}" \
    --pnpm-list "${work}/pnpm-list.json" --pnpm-list-all "${work}/pnpm-list-all.json" \
    --pnpm-lock tools/dashboard/pnpm-lock.yaml --out "${out}/web.zip.cdx.json"

  stage="${work}/jobs" meta="${work}/meta"
  mkdir -p "${stage}" "${meta}"
  handlers="$(node -e 'process.stdout.write(require("/build/tools/dashboard/scripts/jobs-handlers.json").join(" "))')"
  for handler in ${handlers}; do
    # One line, read by tools/dashboard/scripts/lambda-jobs.bundle.test.ts, which bundles each handler
    # with these flags (less --metafile and --outfile) and fails when they differ, so what that test
    # checks and what the zip ships cannot drift apart.
    # --minify --keep-names: jobs.zip is publicly downloadable from v1.0.0, so the bundle is minified
    # rather than shipped as the dashboard's code as written (G spec 12.2 decision A3). --keep-names
    # stops the minifier renaming functions, so an error stack in a customer's logs still names the
    # function that failed; local variables are renamed, and class names are not promised.
    # There is no --legal-comments flag on purpose: esbuild's default for a bundle collects the legal
    # comments at the end of the file, which keeps every dependency's license notice.
    (cd tools/dashboard && pnpm exec esbuild "scripts/${handler}.ts" --bundle --platform=node --target=node24 --format=cjs --conditions=react-server --tsconfig=tsconfig.json --minify --keep-names "--metafile=${meta}/${handler}.json" "--outfile=${stage}/${handler}.js")
  done
  notices="${work}/THIRD-PARTY-NOTICES"
  python3 tools/release/notices.py write --pnpm-list "${work}/pnpm-list.json" --pnpm-list-all "${work}/pnpm-list-all.json" --metafiles "${meta}" --dashboard tools/dashboard --out "${notices}"
  python3 tools/release/pack_web.py --label "release build" customer --open-next tools/dashboard/.open-next --out "${out}" --notices "${notices}"
  cp -R tools/dashboard/drizzle "${stage}/drizzle"
  # The static assets, inside the signed zip (customer-edition install package spec 4.7): the install
  # function copies them into the stack's assets bucket from here, each checked against this manifest,
  # so the bucket only ever receives bytes Lambda's code signing accepted. The manifest sits at the
  # zip's root, beside assets/ rather than inside it, so it never lists itself.
  cp -R tools/dashboard/.open-next/assets "${stage}/assets"
  python3 tools/release/assets.py manifest "${stage}/assets" "${stage}/opsybots-assets.json"
  printf '%s' "${version}" >"${stage}/release-tag"
  python3 tools/release/zipwriter.py "${stage}" "${out}/jobs.zip" --extra=LICENSE=tools/dashboard/LICENSE "--extra=THIRD-PARTY-NOTICES=${notices}"
  # shellcheck disable=SC2086
  python3 tools/release/jobs_zip.py "${out}/jobs.zip" "${version}" ${handlers}
  python3 tools/release/sbom.py jobs --version "${version}" --released-at "${RELEASED_AT}" \
    --metafiles "${meta}" --pnpm-lock tools/dashboard/pnpm-lock.yaml --dashboard tools/dashboard \
    --out "${out}/jobs.zip.cdx.json"
  # Every component of either SBOM has its header line in the notices its zip carries, so the two
  # cannot drift apart; license_check.py, below, holds the three zips' copies to the same bytes.
  python3 tools/release/notices.py check "${out}"
  ;;
*)
  echo "build-inside.sh: unknown target ${target}" >&2
  exit 2
  ;;
esac

python3 tools/release/license_check.py "${out}"
python3 tools/release/layout.py manifest "${target}" "${out}"
