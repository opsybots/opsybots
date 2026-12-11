# The dashboard's build image (customer-edition release engineering spec 4.8). Never built: build.sh
# reads the digest from the FROM line below and runs the build inside exactly that image, at /build.
# The full Debian image, not -slim or -alpine, because it carries Python 3 (build-inside.sh checks),
# which the pack, the zip writer and the SBOM generator need; pnpm comes from corepack, pinned with its
# hash by tools/dashboard/package.json's packageManager. Moving off Node 24, the Lambda runtime the
# dashboard ships to, is a deliberate change, not a Dependabot PR.
FROM node:24-bookworm@sha256:3d27e5c11e5786e309ec3e03f93ae536eb36e6e5eb3714d5eb3300a36157add0
