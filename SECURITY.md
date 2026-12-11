# Security Policy

## Scope

This policy covers the Opsybots agents in this repository and the Opsybots customer edition (the
dashboard customers run in their own AWS accounts). It also covers the services we run ourselves: the
website at opsybots.com, its checkout, and the license service at license.opsybots.com. On those
services, use only your own account and license, run no automated scanning at volume and no load
testing, make no real payments, and touch no other customer's data. Stripe's own terms govern the
checkout pages Stripe hosts. The same policy is published at https://opsybots.com/security/policy/.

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
  has shipped on every supported line, later only by agreement.
- There is currently **no paid bug-bounty program**.

## Supported versions

Every release is one version, `vX.Y.Z`, for everything a customer installs; its line is `X.Y`.

- **Every `X.0` line (`1.0`, `2.0`, and so on) is a long-term support line,** with security fixes
  for **3 years** from its first release. We plan a new one each year.
- **Every other line from `1.1` on is an interim line,** with security fixes until the next line
  ships.
- **`0.x` releases carry no support period.** Support starts with `1.0`.
- **A patch release carries only security fixes and deployability fixes**: changes that keep a
  supported line installable and running, such as a Lambda runtime update ahead of its deprecation,
  or a fix for an AWS API change that breaks a scan or the install. Other bug fixes ship in the next
  line.
- **Security fixes are free.** A patch on a supported line is available to everyone running it.
- **If your subscription may lapse, run an LTS line.** Moving from an interim line to an older LTS
  line is a downgrade, which is not supported, so a customer on an interim line whose subscription
  lapses renews or runs unsupported.

The live table, with each line's dates, is https://opsybots.com/docs/releases.

## Verifying a release

Every Lambda zip from v0.36.0 on is signed with AWS Signer. Beside each one, the release buckets
publish the unsigned build, a CycloneDX 1.6 SBOM, and a release record (`releases/<version>.json`)
listing the SHA-256 of every artifact.

## Safe harbor

If you research the security of Opsybots in good faith and follow this policy, we will treat your
research as authorized. We will not take legal action against you or report you to law enforcement
for it. For research on your own installation, we waive the parts of the
[Dashboard License](https://opsybots.com/legal/dashboard-license/) and the
[Subscription Terms](https://opsybots.com/legal/subscription-terms/) that would otherwise forbid it:
modifying the Dashboard, reverse engineering it, and bypassing its license check.

Good faith means that you:

- test only your own installation, in an AWS account you own or are authorized to test;
- do not access, change or keep anyone else's data, and stop and tell us if you come across any;
- do not disrupt our services or anyone else's: no denial-of-service or load testing, and no
  high-volume automated scanning of opsybots.com or license.opsybots.com;
- use a modified Dashboard, or one whose license check you have bypassed, only for the research;
- do not use social engineering or physical attacks against us, our customers or our providers; and
- report to us privately, and give us the time this policy describes before you disclose.

We cannot authorize testing of systems that AWS, Stripe or any other provider runs. Their own
policies apply. If you are unsure whether something is allowed, ask security@opsybots.com before you
do it.

Thank you for helping keep Opsybots and its users safe.
