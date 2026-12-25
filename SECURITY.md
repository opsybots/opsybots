# Security Policy

## Scope

This policy covers everything an OpsyBots release installs in an AWS account: the agents, their
CloudFormation templates and the dashboard. It also covers the website we run at opsybots.com. On the
website, run no automated scanning at volume and no load testing, and touch no one else's data. The
same policy is published at https://opsybots.com/security/policy/.

## Reporting a vulnerability

Please report security vulnerabilities **privately**, never in a public issue.

1. Email **security@opsybots.com**.
2. Or use GitHub **private vulnerability reporting** on the repository this file is published in:
   the "Report a vulnerability" button on its **Security** tab
   ([direct link](https://github.com/opsybots/opsybots/security/advisories/new)).

Please include the affected version or commit, a description of the issue, and reproduction steps
if you have them. There is no PGP key yet.

## What to expect

- We acknowledge a report within **5 business days**.
- We send our assessment within **14 days**.
- We coordinate disclosure with you, within **90 days** of the report by default: sooner once a fix
  has shipped, later only by agreement.
- There is currently **no paid bug-bounty program**.

## Supported versions

Every release is one version, `vX.Y.Z`, for everything it installs.

**Only the newest release gets security fixes.** When a new release comes out, the one before it stops
getting them, so please keep up to date.

Unless you turned its update check off, the dashboard says when a newer release is out. Every release
is listed at https://opsybots.com/docs/releases.

## Verifying a release

Every Lambda zip is signed with AWS Signer. Beside each one, the release buckets
publish the unsigned build, a CycloneDX 1.6 SBOM, and a release record (`releases/<version>.json`)
listing the SHA-256 of every artifact.

## Safe harbor

If you research the security of OpsyBots in good faith and follow this policy, we will treat your
research as authorized. We will not take legal action against you or report you to law enforcement
for it.

Good faith means that you:

- test only your own installation, in an AWS account you own or are authorized to test;
- do not access, change or keep anyone else's data, and stop and tell us if you come across any;
- do not disrupt our services or anyone else's: no denial-of-service or load testing, and no
  high-volume automated scanning of opsybots.com;
- do not use social engineering or physical attacks against us, our users or our providers; and
- report to us privately, and give us the time this policy describes before you disclose.

We cannot authorize testing of systems that AWS or any other provider runs. Their own policies
apply. If you are unsure whether something is allowed, ask security@opsybots.com before you do it.

Thank you for helping keep OpsyBots and its users safe.
