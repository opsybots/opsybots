# The agents' build image (customer-edition release engineering spec 4.8). Never built: build.sh reads
# the digest from the FROM line below and runs the build inside exactly that image, at /build, and
# Dependabot's docker ecosystem (.github/dependabot.yml, directory /tools/release/images) keeps the
# digest current. Bump the tag and the digest together; moving off Python 3.12 is a deliberate change,
# not a Dependabot PR. The FROM line must stay the only instruction: nothing here installs from a
# package mirror (uv is installed by version and hash, from images/uv-requirements.txt).
FROM python:3.12-bookworm@sha256:5560e9ab8709f459489e5b8aa696eda8a07ef821e14bb122be62d91234bfa98b
