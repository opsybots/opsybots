#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Build a release's unsigned artifacts inside a digest-pinned image, at the fixed path /build
# (customer-edition release engineering spec 4.8): the same bytes on any machine, because the
# toolchain is the image's and nothing else.
#
#   RELEASED_AT=<ISO 8601 UTC> tools/release/build.sh agents|dashboard <vX.Y.Z> <out-dir>
#
# <out-dir> is relative to the repository root, with no leading slash and no .. component.
# RELEASED_AT is preflight's releasedAt (the canary passes its commit's time): the SBOMs carry it,
# never the clock. Run from a clean checkout (CI's, or the clone reproduce.sh makes): the dashboard
# build refuses existing node_modules, .next, .open-next or environment files. Needs docker. The
# dashboard target also needs tools/dashboard: the public tree has none, and refuses (exit 2).
#
# The checkout is mounted read-only at /src and copied to /build inside the container, the build
# runs there, and only <out-dir> is copied back, through its own mount at /out. Nothing is built on
# a bind mount: Docker Desktop for Mac's file sharing cannot take OpenNext's fs.cpSync (it leaves
# copies at mode 0200), and the build cannot write anywhere in the checkout but <out-dir>.
set -euo pipefail

target="${1:?usage: build.sh agents|dashboard <vX.Y.Z> <out-dir>}"
version="${2:?usage: build.sh agents|dashboard <vX.Y.Z> <out-dir>}"
out="${3:?usage: build.sh agents|dashboard <vX.Y.Z> <out-dir>}"
: "${RELEASED_AT:?RELEASED_AT must be the releasedAt preflight fixed}"

version_re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if ! [[ ${version} =~ ${version_re} ]]; then
  echo "build.sh: ${version} is not a canonical version (vX.Y.Z, no suffix, no leading zeros)" >&2
  exit 2
fi
# <out-dir> is mounted read-write at /out: one outside the checkout would be written wherever it points.
case "/${out}/" in
  //*|*/../*)
    echo "build.sh: <out-dir> must be a relative path inside the checkout (no leading slash, no .. component), not ${out}" >&2
    exit 2
    ;;
esac

repo="$(git rev-parse --show-toplevel)"
case "${target}" in
  agents) dockerfile="tools/release/images/python.Dockerfile" ;;
  dashboard)
    # The public tree does not hold the dashboard's source (G spec 12.5): say so here, not from inside the container.
    if [ ! -d "${repo}/tools/dashboard" ]; then
      echo "build.sh: tools/dashboard is not in this tree; the dashboard's source is not published" >&2
      exit 2
    fi
    dockerfile="tools/release/images/node.Dockerfile"
    ;;
  *) echo "build.sh: unknown target ${target} (agents|dashboard)" >&2; exit 2 ;;
esac
image="$(sed -n 's/^FROM \([^ ]*@sha256:[0-9a-f]\{64\}\)$/\1/p' "${repo}/${dockerfile}")"
if [ -z "${image}" ] || [ "$(printf '%s\n' "${image}" | wc -l)" -ne 1 ]; then
  echo "build.sh: ${dockerfile} must hold exactly one FROM <image>@sha256:<digest> line" >&2
  exit 2
fi
# OpenNext switches debug mode on for ANY non-empty value (Boolean(process.env.OPEN_NEXT_DEBUG) in
# 4.1.5's build/helper.js): it logs whole events, cookies included, and is fixed at build.
if [ -n "${OPEN_NEXT_DEBUG:-}" ]; then
  echo "build.sh: refusing to build with OPEN_NEXT_DEBUG set" >&2
  exit 1
fi

mkdir -p "${repo}/${out}"
# The container runs as root, so everything the copy-out writes is root's. On a Linux host that is
# the bind mount's real owner too, and a directory the copy creates (the agents build's functions/)
# would then be root-owned in <out-dir>, where the caller cannot delete its files. So the output is
# handed back to the caller (OUT_OWNER) before the container exits.
# shellcheck disable=SC2016  # the $1..$3 are the container's positional parameters, not this shell's
exec docker run --rm --platform linux/amd64 \
  --volume "${repo}:/src:ro" --volume "${repo}/${out}:/out" \
  --env "RELEASED_AT=${RELEASED_AT}" --env HOME=/tmp/home --env CI=1 --env NEXT_TELEMETRY_DISABLED=1 \
  --env "OUT_OWNER=$(id -u):$(id -g)" \
  "${image}" bash -c 'set -euo pipefail; cp -a /src /build; cd /build; bash tools/release/build-inside.sh "$1" "$2" "$3"; cp -a "$3/." /out/; chown -R "$OUT_OWNER" /out' \
  build-sh "${target}" "${version}" "${out}"
