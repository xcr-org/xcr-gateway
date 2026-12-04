# Contributing to xcr-gateway

Thank you for your interest in Credits. This repository holds the merchant gateway. Bug reports, reviews and
pull requests are welcome.

**Security issues:** please don't open a public issue or pull request. Report them privately
through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new);
the process is in [GOVERNANCE.md](https://github.com/xcr-org/xcr-core/blob/main/docs/GOVERNANCE.md) §9.

## How changes are made

The whole Credits project follows one process, written down in `xcr-core`:
[docs/GOVERNANCE.md](https://github.com/xcr-org/xcr-core/blob/main/docs/GOVERNANCE.md). For this repository, in short:

- **Work in a fork and open a pull request against `main`.** Sign every commit
  (`git config commit.gpgsign true`, with a GPG or SSH signing key added to your GitHub account).
  Pull requests are rebased or squashed; there are no merge commits.
- **Review.** A pull request needs green CI and two maintainer approvals
  ([.github/CODEOWNERS](.github/CODEOWNERS)). These rules are written down but not enforced on
  GitHub yet.
- **Run the checks CI runs** before you push. The README's build and develop sections list them.
- **Branches.** Releases of this repository are cut on `release/X.Y` branches (for example `release/0.5`) and tried against the practice network before they ship. Fixes land on `main` first and are copied to the release branch with `git cherry-pick -x`.
- **This is a Tier 1 repository** ([UPGRADES.md](https://github.com/xcr-org/xcr-core/blob/main/docs/UPGRADES.md) §10):
  its changes need no network coordination. A change that needs a new consensus rule or message
  format belongs in `xcr-core`, and starts as an improvement proposal there
  ([docs/proposals/](https://github.com/xcr-org/xcr-core/tree/main/docs/proposals)).

## Licence of your contribution

By opening a pull request or otherwise contributing, you agree that your contribution is licensed
under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`) in accordance with Section 5 of
that licence, without additional terms.
