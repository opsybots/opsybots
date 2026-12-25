# Release notes

One file per release, `vX.Y.Z.md`, added by the release commit. The release workflow refuses a
release without its notes, and publishes the body in the release record (`notesMarkdown`) and as
the public mirror's release notes. These files are public: no account ids, internal hostnames or
private paths.

```markdown
---
kind: feature
advisories: []
---
What this release changes, for the people who run it.
```

- `kind: feature` for an `X.Y.0`, the release that starts a line.
- `kind: security` for a patch that fixes at least one advisory, listed under `advisories`
  (a CVE or GHSA id where one exists, otherwise `OPSYBOTS-YYYY-NNN`):

  ```yaml
  advisories:
    - OPSYBOTS-2027-001
  ```

- `kind: maintenance` for a patch with deployability fixes only, and `advisories: []`.

The front matter is a strict subset of YAML: at most the two keys `kind` (required) and
`advisories` (optional, empty when absent), list items as `  - ID` (two spaces) or an inline
`[A, B]`, no quotes and no comments; anything else is refused.

A patch carries only security and deployability fixes; anything else ships in the next line.
