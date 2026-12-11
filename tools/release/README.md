# tools/release

The release tooling for Opsybots (the customer-edition release engineering design spec, 2026-10-05).
One product version, `vX.Y.Z`, for everything a customer installs; `release.yml` runs these, and the
release runbook says how to use them by hand.

Ships in the public repository (customer-edition G spec 4.2), whole, dashboard build pieces included,
although the dashboard's own source does not (spec 12.3, A5). The tools that sign, publish and audit
need private files (`.github/release/`) and refuse without them; `build.sh`, `reproduce.sh`,
`verify_artifact.py` and `compare_web.py` are the ones a customer runs, and from a clone without the
dashboard's source `build.sh` and `reproduce.sh` rebuild the agents and the template functions only.
**Standard library only**, so a release depends on no package the release itself does not ship; the
tests may use pytest, PyYAML and jsonschema.

| File | Does |
|---|---|
| `versions.py` | canonical versions, lines, LTS and interim support periods |
| `preflight.py` | the refusals R1 to R8, before anything is built or signed |
| `license.py` | LICENSE as the tools read it (R8, the SBOMs, the records) |
| `build.sh`, `build-inside.sh`, `images/` | the builds, inside digest-pinned images at `/build` |
| `zipwriter.py` | the deterministic zip writer (fixed times, sorted entries, links kept) |
| `pack_web.py`, `assets.py` | the customer web pack, its load check, the asset rules |
| `jobs_zip.py` | the jobs zip's load check |
| `source_maps.py` | the dashboard's zips carry no first-party source map (a `.map` file, or an inline `sourceMappingURL=data:` comment on a line of its own in a `.js`, `.mjs`, `.cjs` or `.css` member); a dangling relative reference and anything under `node_modules` are allowed |
| `license_check.py` | every zip a build wrote carries LICENSE at its root, byte for byte: the dashboard's own in `web.zip`, `web-assets.zip` and `jobs.zip`, the repository's in every other zip; those three, and no other zip, carry one `THIRD-PARTY-NOTICES`, the same in each; and every SBOM's root names its own artifact's SPDX id (`LicenseRef-Opsybots-Commercial` for the dashboard's two, the repository LICENSE's for the rest) |
| `notices.py` | the `THIRD-PARTY-NOTICES` each dashboard zip carries: the license and notice files of every package the dashboard's two SBOMs read, and the build-time check that every SBOM component has its entry |
| `sbom.py`, `pnpm_lock.py`, `schemas/` | the CycloneDX 1.6 SBOMs and the vendored schema the tests check them with |
| `layout.py` | what each build holds and where each file is published |
| `render.py` | the signing-profile mapping in each template listed in `signedTemplates` |
| `notes.py` | the release notes' front matter |
| `record.py` | release records (each artifact entry names its own `license`) and the index |
| `publish.py`, `signing.py`, `awscli.py` | one region's publish leg: stage, sign, check, publish write-once, record, index |
| `ghapi.py` | the GitHub REST calls tools/release makes (paged reads, a GET retried on 429 and 5xx, errors carrying their HTTP status) |
| `verify_artifact.py`, `signature-format.json` | a signed zip is its unsigned build plus a signature (probe 1's format) |
| `compare_web.py`, `web-nondeterminism.json` | two web builds agree once the named per-build fields are blanked |
| `audit_signing.py`, `signing-exceptions.json`, `signing-vouched.json` | every release-profile signature is vouched for by GitHub, by its run as recorded on main once GitHub has deleted it, or excepted |
| `vouch.py` | after each release, records its run and signing jobs on main for the audit |
| `verify_public.py` | a release checked over public HTTPS, as a customer would |
| `release_assets.py` | a GitHub Release's assets: every region's record and the checked SBOMs of the agents and the template functions (the dashboard's SBOMs stay in the buckets) |
| `publish.sh` | the break-glass release, as the operator's SSO admin profile (read from the private identity file) |
| `canary_sign.py` | the main-branch canary's signing step and its unsigned-hash sidecars |
| `scan_supported_lines.py` | the weekly OSV scan of every supported line's SBOMs |
| `reproduce.sh` | rebuild a release and compare it with its record; a public mirror tag works too, through its `Source-Commit` trailer |
| `reproduce_check.py` | reproduce.sh's record checks: every expected artifact rebuilt and compared, from the right bucket; `against-build` compares a rebuild with the run's own builds over exactly the layout's file set (the mirror's rebuild check) |

Tests: `python -m pytest tools/release/tests` (the `check` job runs them on every pull request).
