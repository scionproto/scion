# Security policy

This policy specifies how to report vulnerabilities in the code in this repository
and how we fix and disclose them.

## Reporting a vulnerability

Report vulnerabilities through GitHub's [private vulnerability reporting][report].
If you cannot use GitHub, use the [private vulnerability report form][slack-vuln-form]
on our [Slack workspace][slack].

> [!WARNING]
> **DO NOT** use public GitHub issues, pull requests, public Slack or Matrix rooms.
> If you are not sure whether something is a vulnerability, report it privately anyway.

A report should include:

- a one-line summary;
- the affected components and versions;
- the impact, as you see it;
- a detailed description and steps to reproduce;
- how to credit you (optional).

**We acknowledge reports within 3 Swiss business days**,
keep you informed while we work on a fix and coordinate on the disclosure date with you.
The advisory credits you unless you prefer otherwise.

## How vulnerabilities are handled

### Timeline

| Milestone | Step | Timing |
| --- | --- | --- |
| M0 | The report is received. | — |
| M1 | The report is acknowledged. | Within 3 Swiss business days of M0 |
| M2 | The issue is confirmed and shared under embargo with the pre-disclosure list. | — |
| M3 | The fix is shared with list members as a source-code patch, with any workarounds, so that they can prepare their updates. | — |
| M4 | Disclosure: the fix is merged into `master`, a release is tagged and the [advisory][advisories] is published once its packages are built. | Normally within 90 days of M0 |

### Fixes

The fix is developed in the advisory's [temporary private fork][fork],
both on top of the latest release and on `master`.

### Pre-disclosure list

The pre-disclosure list is open only to [SCION Association members][membership].
How patches are distributed before [M4][timeline] is agreed with list members for each issue,
since publication of a patched build can reveal the issue.

### Releases during an embargo

Regular releases continue during an embargo but **don't include** the security patch.
We provide members of the [pre-disclosure list][pre-disclosure]
with security patches on request.

### Disclosure

The embargo period and the disclosure date are set case by case.
If a vulnerability becomes public or is exploited before [M4][timeline],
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
[pre-disclosure]: #pre-disclosure-list
[timeline]: #timeline
[membership]: https://www.scion.org/membership/
[fork]: https://docs.github.com/en/code-security/tutorials/fix-reported-vulnerabilities/collaborate-in-a-fork
[advisories]: https://github.com/scionproto/scion/security/advisories
[govulncheck]: https://go.dev/doc/security/vuln/
[committees]: https://www.scion.org/association/#committees
