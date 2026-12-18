# Security policy

This policy specifies how to report vulnerabilities in the code in this repository
and how we fix and disclose them.

## Reporting a vulnerability

Report vulnerabilities through GitHub's [private vulnerability reporting][report].
If you cannot use GitHub, use the [private vulnerability report form][slack-vuln-form]
on our [Slack workspace][slack].

**DO NOT** use public GitHub issues, pull requests, public Slack or Matrix rooms.
If you are not sure whether something is a vulnerability, report it privately anyway.

A report should include:

- a one-line summary;
- the affected components and versions;
- the impact, as you see it;
- a detailed description and steps to reproduce;
- how to credit you (optional).

**We acknowledge reports within 3 Swiss business days**,
keep you informed while we work on a fix and coordinate on the disclosure date with you.
The advisory credits you unless you prefer otherwise.

## Supported versions

Fixes are released as a patch release of the latest minor version.
Older versions are fixed at our discretion.

## How vulnerabilities are handled

### Fixes

The fix is developed in the advisory's [temporary private fork][fork],
both on top of the latest release and on `master`.
The patch release contains only the fix.
On the disclosure date the same commit is tagged as the patch release.

### Pre-disclosure list

As soon as we confirm the issue,
we share it under embargo with the members of our pre-disclosure list.
Before disclosure they also receive the fix as a source-code patch and any workarounds,
so that they can prepare their updates.
We don't provide patched builds before disclosure, so members build the patch themselves.
They may apply workarounds and run patched builds on systems they operate,
as long as doing so doesn't reveal the issue to the public.
They must not pass the patch or patched builds on to anyone else before disclosure,
since diffing a patched build against the last release reveals the issue.
The pre-disclosure list is for vendors that ship this code in their products
and for operators that run builds of it in production.
To apply, contact a member of the [TC Implementation][governance] on Slack.

### Disclosure

The embargo period and the disclosure date are set case by case,
normally within 90 days of the report.
On the disclosure date we merge the fix into master, tag the patch release
and publish the [advisory][advisories] once the release packages are built.
If a vulnerability becomes public or is exploited before then,
we release as soon as we can.

### Advisories

Advisories get a CVE ID and a CVSS v4.0 score
and reach Dependabot and [govulncheck][govulncheck] through the GitHub Advisory Database.
Advisories list workarounds when there are any.
Bugs that turn out to be security issues after their fix is merged get an advisory too.
To hear about fixes, watch this repository's releases.

### Protocol flaws

A flaw in the SCION protocol itself affects every implementation.
We plan its fix and disclosure together with the [TC Standardisation][committees]
and the maintainers of other implementations.
Such a fix may need a staged rollout to keep old and new ASes compatible.

## Security team

Reports are handled by an internal security team involving
staff of the pre-disclosure organizations list.

[report]: https://github.com/scionproto/scion/security/advisories/new
[slack-vuln-form]: https://slack.com/shortcuts/Ft0CT032MG3V/6c6cdf55f2a856c6069749d02cc97f33
[slack]: https://join.slack.com/t/scionproto/shared_invite/zt-3ccepqf5z-~piJ5HBOV2dnjIBNGfeJmw
[fork]: https://docs.github.com/en/code-security/tutorials/fix-reported-vulnerabilities/collaborate-in-a-fork
[advisories]: https://github.com/scionproto/scion/security/advisories
[govulncheck]: https://go.dev/doc/security/vuln/
[governance]: https://docs.scion.org/en/latest/dev/contribute.html#governance
[committees]: https://www.scion.org/association/#committees
