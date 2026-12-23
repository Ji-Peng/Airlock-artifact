# Third-Party Dependencies

## `third_party/mlkem-native/`

- **Upstream URL:** https://github.com/pq-code-package/mlkem-native
- **Exact commit:** `88b71c279eb2823dea3dcdd0e955226243a3458c`
- **Licence:** `Apache-2.0 OR ISC OR MIT` (see `third_party/mlkem-native/LICENSE`)
- **Kept:**
  - `mlkem/` (library C and assembly sources, public/config headers, FIPS 202 implementation, and native backends)
  - `META.yml` and `META.py` (scheme metadata and KAT SHA-256 reference hashes)
  - `LICENSE`
  - `README.md`
- **Dropped:**
  - Upstream tests (`test/`)
  - Upstream examples (`examples/`)
  - Formal verification proofs (`proofs/`)
  - CI and repository automation (`.github/`, `scripts/`, `dev/`, `integration/`, `nix/`, `flake.nix`, `flake.lock`, `.envrc`, `.clang-format`, `.clang-tidy`, `.gitignore`, `ruff.toml`)
  - Upstream Makefiles (`Makefile`, `Makefile.Microsoft_nmake`) and auxiliary top-level documentation (`API-CONVENTIONS.md`, `BIBLIOGRAPHY.md`, `BIBLIOGRAPHY.yml`, `BUILDING.md`, `CODEOWNERS`, `CONTRIBUTING.md`, `FIPS202.md`, `MAINTAINERS.md`, `REFERENCE.md`, `RELEASE.md`, `RELICENSE.md`, `SECURITY.md`, `SOUNDNESS.md`, `STDLIB.md`)
