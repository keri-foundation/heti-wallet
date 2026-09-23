# SEDI schema and disclosure status

The wallet vendors the Core and Age schema bytes published by `bakobo/schema` at `1ad7659` in `tests/data/`; tests check their SAIDs. The previous schema SAIDs remain in that repository's registry with their original bytes.

- **Core photo policy (local ~35gi).** The revised Core schema permits both expanded and compact nested claims, resolving the original issuance blocker. The wallet still refuses `photo-without-birthdate` with `e.state.unsupported.core-photo-disclosure.f` as instructed; enabling that level needs a separate policy review and test of exactly what the grant and verifier retain.
- **Core I2I admission (resolved).** The public grant carries the signed Utah agent far credential and registry evidence. Admission verifies that chain before storing Core, and the wallet's end-to-end test checks the held credential and isolated-verifier compact presentation.

The published Age v3 example reveals `asOf` in its over-21 proof, while this wallet's requested policy withholds `asOf` and the other thresholds. The Age schema permits those blocks as SAID strings, and the wallet's real isolated-verifier test checks the resulting grant and store. This is a deliberately stricter disclosure than the source example, not a request to change that example.
