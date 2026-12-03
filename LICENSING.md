<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Licensing

Everything in this repository is free and open-source software, licensed under the
[Apache License, Version 2.0](LICENSE) (`Apache-2.0`).

- **Copyright & patent grants (Sections 2 & 3):** Anyone—including individuals, wallets,
  exchanges, custodians, payment processors, hardware signers, and mobile or desktop app-store
  publishers—may use, copy, modify, integrate, and distribute the code in source or binary form
  under the terms of `Apache-2.0`, which includes an explicit patent licence with defensive
  termination against patent litigation.
- **Contributions (Section 5):** Unless you explicitly state otherwise, any contribution
  intentionally submitted for inclusion in this repository is licensed under `Apache-2.0`,
  without additional terms or a separate contributor licence agreement (CLA). Do not contribute
  code you didn't write unless its licence allows distribution under `Apache-2.0`.
- **Trademarks (Section 6):** `Apache-2.0` does not grant permission to use the project's
  trademarks, currency ticker, or visual marks. Use of the **Credits** and **XCR** names and the
  `∀` mark is governed by [TRADEMARK.md](TRADEMARK.md).

## Third-party code

This core repository builds with zero external Rust crates (`Cargo.lock` contains only the 14
workspace crates). Reference files and test vectors copied from other projects keep their own
licences, as noted beside them (for example the
[RPO reference files](crates/xcr-stark/tests/vectors/rpo/README.md)). Third-party UI and platform
libraries used by Credits Desktop and Credits Mobile are documented in
[`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop),
[`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios),
[`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android), and
[`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui).
