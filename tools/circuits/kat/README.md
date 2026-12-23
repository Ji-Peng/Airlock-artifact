# NIST ACVP ML-KEM Known-Answer Tests (Subset)

These files contain a small subset of official FIPS 203 ML-KEM known-answer test
vectors extracted from the public NIST ACVP-Server repository:

- Repository: `https://github.com/usnistgov/ACVP-Server`
- Commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
- Source paths:
  - `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` -> `ml_kem_keygen_fips203.json` (first 5 AFT cases per parameter set)
  - `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` -> `ml_kem_encap_decap_fips203.json` (first 5 encapsulation AFT cases and first 6 decapsulation VAL cases — covering both valid ciphertexts and modified-ciphertext implicit rejection — per parameter set)
