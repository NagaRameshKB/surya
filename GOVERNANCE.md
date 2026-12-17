# Governance

SURYA is an open-source project under the [Apache License 2.0](LICENSE). This page says who
decides what, how changes are approved, how to become a maintainer, and what the project
promises about its licence.

## Licence pledge

1. **The open-source edition of SURYA stays under the Apache License 2.0.** It will not be
   relicensed to a source-available, copyleft or proprietary licence.
2. **No feature released under it moves to a paid edition.** Once a feature ships in an
   open-source release, it stays in the open-source edition. A paid edition, if one ever exists,
   may only add features of its own.
3. **Changing this pledge** needs a public issue, labelled `governance`, open for at least
   30 days before the change is merged, so that users and contributors can respond.

The project takes contributions under the [Developer Certificate of Origin](CONTRIBUTING.md#4-sign-your-commits-dco)
and has no contributor licence agreement: no one assigns copyright to the project. Relicensing
the code would need the consent of every contributor, which backs this pledge with more than a
promise.

## Roles

- **Contributors** open issues, review, and send pull requests. Anyone can be one.
- **Maintainers** ([MAINTAINERS.md](MAINTAINERS.md)) review and merge pull requests, approve
  design docs, triage issues, and cut releases. `.github/CODEOWNERS` routes reviews to them.
- **Project lead**: today the project has one maintainer, who is also the project lead and
  breaks ties.

## How decisions are made

- **Day-to-day changes** (bug fixes, tests, docs, small improvements) are decided by review: one
  maintainer's approval and green CI.
- **New behaviour** needs a short design doc in `docs/design/` (problem, decisions, threats,
  tests), proposed as a pull request and approved by a maintainer **before** code is written.
  Larger features start from a requirement in `docs/requirements/` and the roadmap.
- **Gates are not negotiable in review**: the architectural invariants and the CI gates listed
  in [CONTRIBUTING.md](CONTRIBUTING.md) are never weakened to merge a change. Changing a gate
  itself needs a design doc like any other new behaviour.
- **With more than one maintainer**, decisions use lazy consensus: a proposal stands if no
  maintainer objects within five working days. An objection that cannot be resolved goes to a
  vote of the maintainers; the project lead breaks a tie.
- **Security reports** follow [SECURITY.md](SECURITY.md) and are handled in private until fixed.

## AI-assisted contributions

Much of SURYA was built with coding agents behind human approval gates
([docs/prompts.md](docs/prompts.md)). Contributions made with AI help are welcome on the same
terms as any other. The human who opens the pull request is its author: they sign off its
commits, answer for its content and licence, and make sure it meets the gates. Pull requests
opened by a maintainer are exempt from the automated sign-off check because the maintainer
already holds the rights and reviews agent-authored commits as their own.

## Becoming a maintainer

A contributor becomes a maintainer after sustained, high-quality contributions over several
months (code, reviews, design docs or triage) and a working knowledge of the invariants and
gates. An existing maintainer nominates them in a pull request that adds them to
`MAINTAINERS.md`; it merges when the maintainers agree under the rules above. A maintainer who
is inactive for a year, or who asks to step down, moves to an emeritus list in the same file.

## Code of conduct

Everyone in project spaces follows the [Code of Conduct](CODE_OF_CONDUCT.md). Maintainers
enforce it.
