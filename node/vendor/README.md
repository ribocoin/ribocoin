# Vendored code

`mldsa-native/` is the portable C part of https://github.com/pq-code-package/mldsa-native,
release v2.1.0, commit c9999d77599a9f0f0281ad745ad59a83f177b22c, unmodified. The assembly and other
CPU-specific backends were left out on purpose: signature checks are consensus, so every machine must run the same code.
License: Apache-2.0 OR ISC OR MIT (see its LICENSE).

To update: copy `mldsa/` and `LICENSE` from the new release tag, delete `mldsa_native_asm.S`, `src/native` and
`src/fips202/native`, update this file, and run the tests (they compare it with an independent implementation).

`../tests/mldsa87_wycheproof.txt` is a reformatted sample of the ML-DSA-87 test vectors of Project Wycheproof
(https://github.com/C2SP/wycheproof), Apache-2.0; the licence text is in `mldsa-native/LICENSE`.
