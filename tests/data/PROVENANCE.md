The Core and Age schema and example files here are byte-for-byte copies from `bakobo/schema` main at `06b60f02`, copied on 2026-10-13 from the `sedi-core/` and `sedi-age/` directories: Sam Smith's schemas at keripy `927c0cb8`, the last re-pin planned before the Summit's 2026-10-16 freeze, and his issued vectors for Guy as the examples (this.i @2j2nu8sd). They pin the published schema SAIDs for tests without requiring the sibling checkout at test time. His Core vector carries DI2I on its utahAgent edge, and his Age vector names DI1I among coreIdentity's operators, which the wallet does not disclose; the tests replace those operators where they need a disclosable Age.

`sedi-age.schema.json`: `EPqXrwPT6b0_KghrrMuIdmuD68Aytv1XK6jU86EumgJV`.
`sedi-core.schema.json`: `EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-`.
Real issuance and admission tests mint their own credentials and evidence.

`sedi-ballot-receipt.schema.json`: `EHgmOzuf8cbn8ApkJthSRpIbHPVRE66EIfbOm7Detc3g`, a byte-for-byte copy of `bakobo/schema` main at `a39a7f0` (`sedi-ballot-receipt/`), copied on 2026-10-02.
